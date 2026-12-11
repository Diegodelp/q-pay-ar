import 'dotenv/config';
import express, { NextFunction, Request, Response } from 'express';
import crypto from 'node:crypto';
import path from 'node:path';
import {
  AccountRow,
  chainHeight,
  createInboundLightning,
  db,
  freeAddressCount,
  getGuardian,
  getSystemAccount,
  insertGuardianKeys,
  insertLedger,
  LedgerRow,
  pinNextReceiveAddress,
  randomTxidHex,
  seedSystemDirectory,
  SIM_SECONDS_PER_BLOCK,
  topUpSystemAddresses,
  UtxoRow,
  utxoBalance,
  VaultAddressRow,
} from './server/db.ts';
import {
  DUST_SATS,
  fromHex,
  guardianHashFor,
  guardianPathWitness,
  guardianSecretFor,
  InputWitnessPayload,
  isWshAddress,
  parseTx,
  Prevout,
  RECOVERY_CSV_BLOCKS,
  scriptToAddress,
  toHex,
  verifyTransaction,
} from './src/lib/pqVault.ts';
import {
  canonicalJson,
  decapsulateMemo,
  encapsulateMemo,
  generateUserPQKeys,
  sha256Hex,
  signCanonicalPayload,
  VAULT_PBKDF2_ITER,
  verifyCanonicalPayload,
} from './src/lib/pqCrypto.ts';
import { Address } from '@scure/btc-signer/payment.js';
import { SecurityMode } from './src/types/wallet.ts';
import {
  accountLevel,
  AutoPolicyRow,
  CanaryRow,
  globalLevel,
  LEVEL_LABELS,
  personalTripped,
  PERSONAL_CANARY_SATS,
  PresignedSweepRow,
  rearmLadderRung,
  recordEvent,
  seedLadder,
  SeismicEventRow,
  SeismicLevel,
  serializeCanary,
  stricterMode,
} from './server/seismograph.ts';
import { appCors, handleHandshake, handleIdentity, pqChannelMiddleware, serverIdentity } from './server/pqChannel.ts';

const isProd = process.env.NODE_ENV === 'production';
if (isProd && !process.env.SESSION_SECRET) {
  console.error('SESSION_SECRET es obligatorio en producción.');
  process.exit(1);
}
const SESSION_SECRET = process.env.SESSION_SECRET || crypto.randomBytes(32).toString('hex');
const ACTION_MAX_SKEW_MS = 5 * 60 * 1000;
const MAX_FEE_RATE = 1000;
const AUTH_RATE_LIMIT = Number(process.env.AUTH_RATE_LIMIT) || 30;
const TIERS = [5, 10, 20];

interface AuthenticatedRequest extends Request {
  account?: AccountRow;
}

class HttpError extends Error {
  constructor(public status: number, message: string) {
    super(message);
  }
}

// ---------------------------------------------------------------------------
// Sesión y límites
// ---------------------------------------------------------------------------

function signSessionToken(accountId: string): string {
  const payload = { sub: accountId, iat: Date.now(), exp: Date.now() + 1000 * 60 * 60 * 12 };
  const encoded = Buffer.from(JSON.stringify(payload)).toString('base64url');
  const sig = crypto.createHmac('sha256', SESSION_SECRET).update(encoded).digest('base64url');
  return `${encoded}.${sig}`;
}

function verifySessionToken(token: string): string | null {
  const [encoded, sig] = token.split('.');
  if (!encoded || !sig) return null;
  const expected = crypto.createHmac('sha256', SESSION_SECRET).update(encoded).digest('base64url');
  const a = Buffer.from(sig);
  const b = Buffer.from(expected);
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) return null;
  try {
    const parsed = JSON.parse(Buffer.from(encoded, 'base64url').toString('utf8')) as { sub: string; exp: number };
    return parsed.sub && Date.now() < parsed.exp ? parsed.sub : null;
  } catch {
    return null;
  }
}

function requireAuth(req: AuthenticatedRequest, res: Response, next: NextFunction) {
  const header = req.headers.authorization;
  const sub = header?.startsWith('Bearer ') ? verifySessionToken(header.slice(7)) : null;
  const account = sub ? (db.prepare('SELECT * FROM accounts WHERE id = ?').get(sub) as AccountRow | undefined) : undefined;
  if (!account || account.is_system) {
    res.status(401).json({ error: 'Sesión inválida o expirada.' });
    return;
  }
  req.account = account;
  next();
}

const buckets = new Map<string, { count: number; reset: number }>();
function hitLimit(key: string, limit: number, windowMs: number): boolean {
  const now = Date.now();
  const b = buckets.get(key);
  if (!b || b.reset < now) {
    buckets.set(key, { count: 1, reset: now + windowMs });
    return false;
  }
  b.count++;
  return b.count > limit;
}
function authRateLimit(req: Request, res: Response, next: NextFunction) {
  if (hitLimit(`ip:${req.ip}`, AUTH_RATE_LIMIT, 60_000)) {
    res.status(429).json({ error: 'Demasiados intentos. Esperá un minuto.' });
    return;
  }
  next();
}

/**
 * Verifica una acción firmada con ML-DSA-65: firma, acción, alias, frescura, campos ligados
 * y nonce de un solo uso (protege contra reutilizar firmas viejas con un token robado).
 */
function checkAction(
  account: Pick<AccountRow, 'id' | 'alias' | 'ml_dsa_public_key'>,
  signedPayload: unknown,
  signature: unknown,
  action: string,
  fields: Record<string, unknown> = {}
) {
  if (!signedPayload || typeof signedPayload !== 'object' || typeof signature !== 'string') {
    throw new HttpError(400, 'Falta la autorización ML-DSA-65.');
  }
  const p = signedPayload as Record<string, unknown>;
  if (!verifyCanonicalPayload(p, signature, account.ml_dsa_public_key)) {
    throw new HttpError(403, 'Firma ML-DSA-65 inválida.');
  }
  if (p.action !== action || p.alias !== account.alias) throw new HttpError(403, 'La firma no corresponde a esta acción.');
  if (typeof p.ts !== 'number' || Math.abs(Date.now() - p.ts) > ACTION_MAX_SKEW_MS) {
    throw new HttpError(403, 'Autorización vencida.');
  }
  for (const [k, v] of Object.entries(fields)) {
    if (canonicalJson(p[k]) !== canonicalJson(v)) throw new HttpError(403, `La firma no cubre el valor de "${k}".`);
  }
  if (typeof p.nonce !== 'string' || !/^[0-9a-f]{32}$/.test(p.nonce)) throw new HttpError(400, 'Nonce inválido.');
  db.prepare('DELETE FROM used_nonces WHERE expires_at < ?').run(Date.now());
  try {
    db.prepare('INSERT INTO used_nonces (nonce, account_id, expires_at) VALUES (?, ?, ?)').run(
      p.nonce,
      account.id,
      Date.now() + 2 * ACTION_MAX_SKEW_MS
    );
  } catch {
    throw new HttpError(409, 'Esta autorización ya fue usada.');
  }
}

function route(handler: (req: AuthenticatedRequest, res: Response) => Promise<void> | void) {
  return async (req: AuthenticatedRequest, res: Response) => {
    try {
      await handler(req, res);
    } catch (err) {
      if (err instanceof HttpError) {
        res.status(err.status).json({ error: err.message });
      } else {
        console.error(err);
        res.status(500).json({ error: 'Error interno.' });
      }
    }
  };
}

// ---------------------------------------------------------------------------
// Serialización
// ---------------------------------------------------------------------------

function normalizeAlias(raw: string): string {
  const cleaned = raw.trim().toLowerCase().replace(/[^a-z0-9._-]/g, '');
  if (!cleaned) return '';
  return cleaned.includes('.') ? cleaned : `${cleaned}.qpay.ar`;
}

function parseTier(raw: unknown): 5 | 10 | 20 {
  const n = Number(raw);
  return n === 20 ? 20 : n === 10 ? 10 : 5;
}

function getCryptoMarketRates() {
  const minuteBucket = Math.floor(Date.now() / 60000);
  const btcUsd = Number((94850 + Math.sin(minuteBucket * 0.25) * 320).toFixed(2));
  return { btcUsd, satUsd: btcUsd / 100_000_000, feeRateSatVb: 12, estimatedTxFeeSats: 12 * 400, updatedAt: new Date().toISOString() };
}

function serializeAccount(acc: AccountRow) {
  return {
    id: acc.id,
    alias: acc.alias,
    displayName: acc.display_name,
    btcReceiveAddress: acc.receive_address,
    nextSlot: acc.next_slot,
    freeAddresses: freeAddressCount(acc.id),
    btcSats: utxoBalance(acc.id),
    lightningSats: acc.lightning_sats,
    usdcBalance: Number(acc.usdc_balance.toFixed(2)),
    securityMode: acc.security_mode,
    defaultMultisigN: parseTier(acc.default_multisig_n),
    mlKemPublicKey: acc.ml_kem_public_key,
    mlDsaPublicKey: acc.ml_dsa_public_key,
    guardianMlKemPublicKey: acc.guardian_ml_kem_public_key,
    encryptedVaultBlob: acc.encrypted_vault_blob,
    createdAt: acc.created_at,
  };
}

function serializeUtxo(u: UtxoRow, height: number) {
  return {
    id: u.id,
    txid: u.txid,
    vout: u.vout,
    address: u.address,
    derivationIndex: u.slot,
    amountSats: u.amount_sats,
    status: u.status,
    pubkeyExposed: Boolean(u.exposed),
    scriptType: u.script_type,
    multisigN: u.multisig_n,
    confirmedHeight: u.confirmed_height,
    ageBlocks: Math.max(0, height - u.confirmed_height),
    spentInTxid: u.spent_in_txid,
    createdAt: u.created_at,
  };
}

function serializeLedger(row: LedgerRow) {
  return {
    id: row.id,
    txType: row.tx_type,
    senderId: row.sender_id,
    recipientId: row.recipient_id,
    senderAlias: row.sender_alias,
    recipientAlias: row.recipient_alias,
    asset: row.asset,
    amount: row.amount,
    secondaryAsset: row.secondary_asset,
    secondaryAmount: row.secondary_amount,
    btcUsdRate: row.btc_usd_rate,
    btcTxid: row.btc_txid,
    btcRawHex: row.btc_raw_hex,
    feeSats: row.fee_sats,
    coSignedByGuardian: Boolean(row.co_signed_by_guardian),
    broadcastMode: row.broadcast_mode,
    minerTunnelCiphertext: row.miner_tunnel_ciphertext,
    minerTunnelIv: row.miner_tunnel_iv,
    minerTunnelEncryptedTx: row.miner_tunnel_encrypted_tx,
    minerPoolAlias: row.miner_pool_alias,
    minerReceiptSignature: row.miner_receipt_signature,
    minerReceiptPubkey: row.miner_receipt_pubkey,
    minerReceiptPayloadJson: row.miner_receipt_payload_json,
    mlDsaSignature: row.ml_dsa_signature,
    senderMlDsaPublicKey: row.sender_ml_dsa_public_key,
    signedPayloadJson: row.signed_payload_json,
    mlKemCiphertext: row.ml_kem_ciphertext,
    memoIv: row.memo_iv,
    encryptedMemo: row.encrypted_memo,
    createdAt: row.created_at,
  };
}

function contactOf(c: AccountRow) {
  return {
    id: c.id,
    alias: c.alias,
    displayName: c.display_name,
    mlKemPublicKey: c.ml_kem_public_key,
    mlDsaPublicKey: c.ml_dsa_public_key,
    isMerchant: Boolean(c.is_merchant),
  };
}

function memoFields(body: Record<string, unknown>) {
  return {
    ml_kem_ciphertext: typeof body.mlKemCiphertext === 'string' ? body.mlKemCiphertext : null,
    memo_iv: typeof body.memoIv === 'string' ? body.memoIv : null,
    encrypted_memo: typeof body.encryptedMemo === 'string' ? body.encryptedMemo : null,
  };
}

// ---------------------------------------------------------------------------
// Cadena simulada: acreditar UTXOs y túnel al minero
// ---------------------------------------------------------------------------

/** Acredita un UTXO en una dirección de bóveda conocida y rota la dirección visible si hacía falta. */
function creditVaultOutput(addr: VaultAddressRow, txid: string, vout: number, amountSats: number) {
  const reused = db
    .prepare(`SELECT 1 FROM utxos WHERE address = ? AND status = 'spent' LIMIT 1`)
    .get(addr.address);
  db.prepare(
    `INSERT INTO utxos (id, account_id, txid, vout, address, script_type, slot, multisig_n, amount_sats, status, exposed, confirmed_height, created_at)
     VALUES (?, ?, ?, ?, ?, 'pq_vault', ?, ?, ?, 'virgin', ?, ?, ?)`
  ).run(
    `utxo_${crypto.randomUUID()}`,
    addr.account_id,
    txid,
    vout,
    addr.address,
    addr.slot,
    addr.multisig_n,
    amountSats,
    reused ? 1 : 0,
    chainHeight(),
    new Date().toISOString()
  );
  const wasPinned = addr.status === 'pinned';
  db.prepare(`UPDATE vault_addresses SET status = 'used' WHERE address = ?`).run(addr.address);
  if (wasPinned) pinNextReceiveAddress(addr.account_id);
}

interface MinerSeal {
  minerTunnelCiphertext: string;
  minerTunnelIv: string;
  minerTunnelEncryptedTx: string;
  minerPoolAlias: string;
  minerReceiptSignature: string;
  minerReceiptPubkey: string;
  minerReceiptPayloadJson: string;
}

/**
 * Simulación del envío directo a un pool: la tx viaja encapsulada con ML-KEM-768 y el "enclave"
 * del minero la vuelve a validar de forma independiente antes de firmar el acuse ML-DSA-65.
 * En producción esto es un pool real con transporte TLS híbrido postcuántico.
 */
async function sealAndVerifyMinerTunnel(rawHex: string, prevouts: Prevout[], senderAlias: string): Promise<MinerSeal> {
  const miner = getSystemAccount('minero.privado.ar');
  if (!miner) throw new HttpError(503, 'No hay pool privado disponible.');
  const sealed = await encapsulateMemo(JSON.stringify({ rawHex, prevouts, senderAlias }), miner.account.ml_kem_public_key);

  // Enclave del minero
  const opened = JSON.parse(await decapsulateMemo(sealed, miner.keys.ml_kem_secret_key)) as { rawHex: string; prevouts: Prevout[] };
  const tx = parseTx(opened.rawHex);
  const check = verifyTransaction(tx, opened.prevouts);
  const receipt = {
    action: 'miner_block_inclusion',
    minerAlias: miner.account.alias,
    btcTxid: tx.id,
    height: chainHeight() + 1,
    vsize: check.vsize,
    feeSats: check.feeSats,
    rawBytes: opened.rawHex.length / 2,
    publicMempoolBypassed: true,
    tunnelCiphertextSha256: await sha256Hex(sealed.mlKemCiphertextB64),
    inputs: check.inputs,
    includedAt: new Date().toISOString(),
  };
  return {
    minerTunnelCiphertext: sealed.mlKemCiphertextB64,
    minerTunnelIv: sealed.ivB64,
    minerTunnelEncryptedTx: sealed.encryptedMemoB64,
    minerPoolAlias: miner.account.alias,
    minerReceiptSignature: signCanonicalPayload(receipt, miner.keys.ml_dsa_secret_key),
    minerReceiptPubkey: miner.account.ml_dsa_public_key,
    minerReceiptPayloadJson: canonicalJson(receipt),
  };
}

/** Resuelve las entradas de una tx contra la base: deben ser UTXOs sin gastar de la cuenta. */
function resolveInputs(account: AccountRow, tx: ReturnType<typeof parseTx>): UtxoRow[] {
  const seen = new Set<string>();
  const rows: UtxoRow[] = [];
  for (let i = 0; i < tx.inputsLength; i++) {
    const inp = tx.getInput(i);
    if (!inp.txid || inp.index === undefined) throw new HttpError(400, `Entrada #${i} incompleta.`);
    const txid = toHex(inp.txid);
    const key = `${txid}:${inp.index}`;
    if (seen.has(key)) throw new HttpError(400, 'Entrada duplicada.');
    seen.add(key);
    const row = db.prepare('SELECT * FROM utxos WHERE txid = ? AND vout = ?').get(txid, inp.index) as UtxoRow | undefined;
    if (!row || row.account_id !== account.id || row.status !== 'virgin') {
      throw new HttpError(400, `La entrada #${i} no es un UTXO disponible de tu bóveda.`);
    }
    rows.push(row);
  }
  return rows;
}

function decodeOutputs(tx: ReturnType<typeof parseTx>) {
  const outputs: Array<{ vout: number; address: string; amountSats: number; owner: VaultAddressRow | null }> = [];
  for (let i = 0; i < tx.outputsLength; i++) {
    const o = tx.getOutput(i);
    const address = o.script ? scriptToAddress(o.script) : null;
    if (!address) throw new HttpError(400, `La salida #${i} no es una dirección estándar.`);
    const amountSats = Number(o.amount ?? 0n);
    if (!Number.isSafeInteger(amountSats) || amountSats < DUST_SATS) throw new HttpError(400, `La salida #${i} está por debajo del dust.`);
    const owner = (db.prepare('SELECT * FROM vault_addresses WHERE address = ?').get(address) as VaultAddressRow | undefined) ?? null;
    outputs.push({ vout: i, address, amountSats, owner });
  }
  return outputs;
}

/** Commit atómico de un gasto: marca entradas (falla si alguna ya se gastó) y acredita salidas. */
function commitSpend(params: {
  rows: UtxoRow[];
  txid: string;
  outputs: ReturnType<typeof decodeOutputs>;
  ledger: Parameters<typeof insertLedger>[0];
}) {
  db.transaction(() => {
    for (const r of params.rows) {
      const changed = db
        .prepare(`UPDATE utxos SET status = 'spent', exposed = 1, spent_in_txid = ? WHERE id = ? AND status = 'virgin'`)
        .run(params.txid, r.id).changes;
      if (changed !== 1) throw new HttpError(409, 'Una de las entradas ya fue gastada.');
    }
    for (const o of params.outputs) {
      if (o.owner) creditVaultOutput(o.owner, params.txid, o.vout, o.amountSats);
    }
    insertLedger(params.ledger);
  })();
}

function buildWorkspace(acc: AccountRow) {
  const height = chainHeight();
  const utxos = db
    .prepare(
      `SELECT * FROM utxos WHERE account_id = ? AND (status = 'virgin' OR id IN (
         SELECT id FROM utxos WHERE account_id = ? AND status = 'spent' ORDER BY created_at DESC LIMIT 40))
       ORDER BY created_at DESC`
    )
    .all(acc.id, acc.id) as UtxoRow[];
  const ledger = db
    .prepare(`SELECT * FROM ledger WHERE sender_id = ? OR recipient_id = ? ORDER BY created_at DESC LIMIT 60`)
    .all(acc.id, acc.id) as LedgerRow[];
  const contacts = db
    .prepare(`SELECT * FROM accounts WHERE id != ? AND alias != 'minero.privado.ar' ORDER BY is_system DESC, display_name ASC LIMIT 25`)
    .all(acc.id) as AccountRow[];
  const miner = getSystemAccount('minero.privado.ar');
  return {
    account: serializeAccount(acc),
    utxos: utxos.map((u) => serializeUtxo(u, height)),
    ledger: ledger.map(serializeLedger),
    contacts: contacts.map(contactOf),
    rates: getCryptoMarketRates(),
    chain: { height, simSecondsPerBlock: SIM_SECONDS_PER_BLOCK, recoveryCsvBlocks: RECOVERY_CSV_BLOCKS },
    seismo: (() => {
      const level = accountLevel(acc.id);
      return { level, label: LEVEL_LABELS[level], personalTripped: personalTripped(acc.id) };
    })(),
    minerTunnel: miner
      ? {
          alias: miner.account.alias,
          displayName: miner.account.display_name,
          mlKemPublicKey: miner.account.ml_kem_public_key,
          mlDsaPublicKey: miner.account.ml_dsa_public_key,
        }
      : null,
  };
}

function freshAccount(id: string): AccountRow {
  return db.prepare('SELECT * FROM accounts WHERE id = ?').get(id) as AccountRow;
}

function creditGenesisIfNeeded(accountId: string) {
  const acc = freshAccount(accountId);
  if (acc.genesis_credited || !acc.receive_address) return;
  const addr = db.prepare('SELECT * FROM vault_addresses WHERE address = ?').get(acc.receive_address) as VaultAddressRow;
  const txid = randomTxidHex();
  db.transaction(() => {
    creditVaultOutput(addr, txid, 0, 400_000);
    db.prepare('UPDATE accounts SET genesis_credited = 1 WHERE id = ?').run(accountId);
    insertLedger({
      tx_type: 'welcome_credit',
      sender_id: 'genesis.qpay.ar',
      recipient_id: accountId,
      sender_alias: 'genesis.qpay.ar',
      recipient_alias: acc.alias,
      asset: 'BTC',
      amount: 400_000,
      btc_txid: txid,
      ml_dsa_signature: '',
      sender_ml_dsa_public_key: '',
      signed_payload_json: '{}',
    });
  })();
}

// ---------------------------------------------------------------------------
// Servidor
// ---------------------------------------------------------------------------

// ---------------------------------------------------------------------------
// Endurecimiento del navegador: la semilla vive en esta página, así que nada que no
// venga de este mismo origen puede ejecutarse, cargarse ni recibir datos.
// ---------------------------------------------------------------------------
const CONTENT_SECURITY_POLICY = [
  "default-src 'none'",
  "script-src 'self'", // sin inline, sin eval, sin CDNs
  "style-src 'self'",
  "font-src 'self'",
  "img-src 'self' data:", // el QR se genera como data: URL
  "connect-src 'self'", // la página solo puede hablar con su propio servidor
  "manifest-src 'self'",
  "base-uri 'none'",
  "form-action 'self'",
  "frame-ancestors 'none'", // nadie puede embeber la billetera (clickjacking)
  "object-src 'none'",
].join('; ');

function securityHeaders(req: Request, res: Response, next: NextFunction) {
  // En desarrollo Vite inyecta scripts inline para recarga en caliente: la CSP rige en producción.
  if (isProd) {
    // Detrás de HTTPS, además, ningún recurso puede cargarse por HTTP plano.
    res.setHeader('Content-Security-Policy', req.secure ? `${CONTENT_SECURITY_POLICY}; upgrade-insecure-requests` : CONTENT_SECURITY_POLICY);
  }
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('Referrer-Policy', 'no-referrer');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Cross-Origin-Opener-Policy', 'same-origin');
  res.setHeader('Cross-Origin-Resource-Policy', 'same-origin');
  res.setHeader('Permissions-Policy', 'camera=(), microphone=(), geolocation=(), payment=(), usb=(), serial=(), bluetooth=()');
  if (req.secure) res.setHeader('Strict-Transport-Security', 'max-age=63072000; includeSubDomains');
  if (req.path.startsWith('/api/')) res.setHeader('Cache-Control', 'no-store');
  next();
}

// ---------------------------------------------------------------------------
// Sismógrafo: respuesta automática pre-autorizada
// ---------------------------------------------------------------------------

/** Estado real de un barrido guardado: deja de servir si alguna entrada ya se gastó. */
function sweepStatus(s: PresignedSweepRow): PresignedSweepRow['status'] {
  if (s.status !== 'held') return s.status;
  const ids = JSON.parse(s.input_ids_json) as string[];
  const live = ids.every((id) => (db.prepare('SELECT status FROM utxos WHERE id = ?').get(id) as { status: string } | undefined)?.status === 'virgin');
  if (!live) {
    db.prepare(`UPDATE presigned_sweeps SET status = 'stale' WHERE id = ?`).run(s.id);
    return 'stale';
  }
  return 'held';
}

/** Emite por el pool privado el barrido que el usuario firmó de antemano. */
async function broadcastHeldSweep(acc: AccountRow): Promise<string | null> {
  const s = db.prepare(`SELECT * FROM presigned_sweeps WHERE account_id = ? AND status = 'held' ORDER BY created_at DESC LIMIT 1`).get(acc.id) as PresignedSweepRow | undefined;
  if (!s || sweepStatus(s) !== 'held') return null;
  const tx = parseTx(s.tx_hex);
  try {
    const rows = resolveInputs(acc, tx);
    const outputs = decodeOutputs(tx);
    const prevouts: Prevout[] = rows.map((r) => ({ address: r.address, amountSats: r.amount_sats, kind: 'p2tr' }));
    const check = verifyTransaction(tx, prevouts);
    const seal = await sealAndVerifyMinerTunnel(tx.hex, prevouts, acc.alias);
    commitSpend({
      rows,
      txid: tx.id,
      outputs,
      ledger: {
        tx_type: 'seismic_sweep',
        sender_id: acc.id,
        recipient_id: acc.id,
        sender_alias: acc.alias,
        recipient_alias: `${acc.alias} (barrido automático)`,
        asset: 'BTC',
        amount: check.totalOut,
        btc_txid: tx.id,
        btc_raw_hex: tx.hex,
        fee_sats: check.feeSats,
        broadcast_mode: 'private_pool',
        miner_tunnel_ciphertext: seal.minerTunnelCiphertext,
        miner_tunnel_iv: seal.minerTunnelIv,
        miner_tunnel_encrypted_tx: seal.minerTunnelEncryptedTx,
        miner_pool_alias: seal.minerPoolAlias,
        miner_receipt_signature: seal.minerReceiptSignature,
        miner_receipt_pubkey: seal.minerReceiptPubkey,
        miner_receipt_payload_json: seal.minerReceiptPayloadJson,
        ml_dsa_signature: s.ml_dsa_signature,
        sender_ml_dsa_public_key: acc.ml_dsa_public_key,
        signed_payload_json: s.signed_payload_json,
      },
    });
    db.prepare(`UPDATE presigned_sweeps SET status = 'broadcast', broadcast_at = ? WHERE id = ?`).run(new Date().toISOString(), s.id);
    return tx.id;
  } catch (err) {
    console.warn('Barrido presignado descartado:', err instanceof Error ? err.message : err);
    db.prepare(`UPDATE presigned_sweeps SET status = 'stale' WHERE id = ?`).run(s.id);
    return null;
  }
}

interface AutoResponse {
  accountId: string;
  level: SeismicLevel;
  modeBefore: SecurityMode;
  modeAfter: SecurityMode;
  sweepTxid: string | null;
}

/**
 * Aplica las políticas firmadas. Solo endurece el modo (nunca lo relaja) y emite el barrido
 * guardado; bajar el modo sigue exigiendo una firma nueva del usuario.
 */
async function runAutoResponse(onlyAccountId?: string): Promise<AutoResponse[]> {
  const policies = (onlyAccountId
    ? db.prepare('SELECT * FROM auto_policies WHERE account_id = ?').all(onlyAccountId)
    : db.prepare('SELECT * FROM auto_policies').all()) as AutoPolicyRow[];
  const out: AutoResponse[] = [];
  for (const p of policies) {
    const level = accountLevel(p.account_id);
    if (level < p.threshold) continue;
    const acc = freshAccount(p.account_id);
    const modeAfter = stricterMode(acc.security_mode, p.target_mode);
    if (modeAfter !== acc.security_mode) {
      db.prepare('UPDATE accounts SET security_mode = ? WHERE id = ?').run(modeAfter, acc.id);
    }
    const sweepTxid = await broadcastHeldSweep(freshAccount(acc.id));
    out.push({ accountId: acc.id, level, modeBefore: acc.security_mode, modeAfter, sweepTxid });
  }
  return out;
}

async function startServer() {
  seedSystemDirectory();
  seedLadder();
  const app = express();
  app.set('trust proxy', 1);
  app.use(express.json({ limit: '1mb' }));
  app.disable('x-powered-by');
  app.use(securityHeaders);
  // Canal postcuántico: va antes que todo lo demás para que las llamadas selladas pasen por
  // los mismos límites, autenticación y rutas que las directas.
  app.use(appCors);
  app.post('/api/pq/handshake', (req, res, next) => {
    if (hitLimit(`hs:${req.ip}`, 120, 60_000)) {
      res.status(429).json({ error: 'Demasiados apretones de manos.' });
      return;
    }
    next();
  }, handleHandshake);
  app.get('/api/pq/identity', handleIdentity);
  app.use(pqChannelMiddleware);
  app.use('/api/auth', authRateLimit);

  // --- Registro ------------------------------------------------------------
  app.post(
    '/api/auth/register',
    route(async (req, res) => {
      const b = req.body ?? {};
      const alias = normalizeAlias(String(b.alias || ''));
      const displayName = String(b.displayName || '').trim().slice(0, 64);
      if (!alias || alias.length < 5 || alias.length > 48) throw new HttpError(400, 'El alias debe tener entre 5 y 48 caracteres.');
      if (!displayName) throw new HttpError(400, 'Ingresá un nombre para la bóveda.');
      for (const k of ['mlKemPublicKey', 'mlDsaPublicKey', 'encryptedVaultBlob', 'authSaltB64', 'authVerifierHex']) {
        if (typeof b[k] !== 'string' || !b[k]) throw new HttpError(400, `Falta ${k}.`);
      }
      const authIter = Number(b.authIter);
      if (!Number.isInteger(authIter) || authIter < 300_000) throw new HttpError(400, 'Iteraciones PBKDF2 insuficientes.');
      if (!/^[0-9a-f]{64}$/.test(b.authVerifierHex)) throw new HttpError(400, 'Verificador inválido.');
      if (db.prepare('SELECT 1 FROM accounts WHERE alias = ?').get(alias)) throw new HttpError(409, 'Ese alias ya está registrado.');

      const id = `usr_${crypto.randomUUID()}`;
      checkAction({ id, alias, ml_dsa_public_key: b.mlDsaPublicKey }, b.signedPayload, b.signature, 'register', {
        mlKemPublicKey: b.mlKemPublicKey,
      });

      const gpq = generateUserPQKeys();
      const now = new Date().toISOString();
      const tier = parseTier(b.multisigN);
      db.transaction(() => {
        db.prepare(
          `INSERT INTO accounts (id, alias, display_name, lightning_sats, usdc_balance, default_multisig_n, ml_kem_public_key,
             ml_dsa_public_key, guardian_ml_kem_public_key, encrypted_vault_blob, auth_salt, auth_iter, auth_verifier, created_at)
           VALUES (?, ?, ?, 120000, 250, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
        ).run(id, alias, displayName, tier, b.mlKemPublicKey, b.mlDsaPublicKey, gpq.mlKemPublicKeyB64, b.encryptedVaultBlob,
          b.authSaltB64, authIter, b.authVerifierHex, now);
        insertGuardianKeys(id, crypto.randomBytes(32).toString('hex'), gpq.mlKemSecretKeyB64);
        // UTXO Taproot de demostración (llave expuesta) para probar el barrido.
        const tAddr = String(b.exposedDemoTaprootAddress || '');
        let isTr = false;
        try {
          isTr = Address().decode(tAddr).type === 'tr';
        } catch {
          isTr = false;
        }
        if (isTr) {
          db.prepare(
            `INSERT INTO utxos (id, account_id, txid, vout, address, script_type, slot, multisig_n, amount_sats, status, exposed, confirmed_height, created_at)
             VALUES (?, ?, ?, 0, ?, 'p2tr_exposed', 900, 1, 50000, 'virgin', 1, ?, ?)`
          ).run(`utxo_${crypto.randomUUID()}`, id, randomTxidHex(), tAddr, chainHeight(), now);
        }
        insertLedger({
          tx_type: 'welcome_credit',
          sender_id: 'genesis.qpay.ar',
          recipient_id: id,
          sender_alias: 'genesis.qpay.ar',
          recipient_alias: alias,
          asset: 'LN',
          amount: 120_000,
          secondary_asset: 'USDC',
          secondary_amount: 250,
          ml_dsa_signature: b.signature,
          sender_ml_dsa_public_key: b.mlDsaPublicKey,
          signed_payload_json: canonicalJson(b.signedPayload),
        });
      })();
      const acc = freshAccount(id);
      await createInboundLightning(acc, 25_000, 'Pago Lightning cifrado con tu llave ML-KEM-768');
      res.status(201).json({ token: signSessionToken(id), account: serializeAccount(freshAccount(id)) });
    })
  );

  // --- Login en 3 pasos: desafío → (desbloqueo del blob) → firma ML-DSA ------
  app.post(
    '/api/auth/challenge',
    route((req, res) => {
      const alias = normalizeAlias(String(req.body?.alias || ''));
      if (!alias) throw new HttpError(400, 'Ingresá tu alias.');
      const acc = db.prepare('SELECT * FROM accounts WHERE alias = ? AND is_system = 0').get(alias) as AccountRow | undefined;
      const nonce = crypto.randomBytes(24).toString('hex');
      db.prepare('DELETE FROM auth_challenges WHERE expires_at < ?').run(Date.now());
      db.prepare('INSERT INTO auth_challenges (nonce, alias, expires_at) VALUES (?, ?, ?)').run(nonce, alias, Date.now() + 5 * 60_000);
      // Para alias inexistentes se devuelve una sal determinística: no revela qué alias existen.
      const fakeSalt = crypto.createHmac('sha256', SESSION_SECRET).update(`salt:${alias}`).digest().subarray(0, 16).toString('base64');
      res.json({ alias, nonce, authSaltB64: acc?.auth_salt || fakeSalt, authIter: acc?.auth_iter || VAULT_PBKDF2_ITER });
    })
  );

  app.post(
    '/api/auth/unlock',
    route((req, res) => {
      const alias = normalizeAlias(String(req.body?.alias || ''));
      const authKeyHex = String(req.body?.authKeyHex || '');
      if (hitLimit(`unlock:${alias}`, 5, 15 * 60_000)) {
        throw new HttpError(429, 'Demasiados intentos fallidos para este alias. Esperá 15 minutos.');
      }
      const acc = db.prepare('SELECT * FROM accounts WHERE alias = ? AND is_system = 0').get(alias) as AccountRow | undefined;
      const given = crypto.createHash('sha256').update(Buffer.from(/^[0-9a-f]{64}$/.test(authKeyHex) ? authKeyHex : '00', 'hex')).digest();
      const expected = Buffer.from(acc?.auth_verifier || '0'.repeat(64), 'hex');
      if (!acc || !crypto.timingSafeEqual(given, expected)) throw new HttpError(401, 'Alias o contraseña incorrectos.');
      buckets.delete(`unlock:${alias}`);
      res.json({ encryptedVaultBlob: acc.encrypted_vault_blob });
    })
  );

  app.post(
    '/api/auth/login',
    route((req, res) => {
      const alias = normalizeAlias(String(req.body?.alias || ''));
      const { nonce, signature } = req.body ?? {};
      const ch = db.prepare('SELECT * FROM auth_challenges WHERE nonce = ? AND alias = ?').get(String(nonce), alias) as
        | { expires_at: number }
        | undefined;
      if (!ch || ch.expires_at < Date.now()) throw new HttpError(401, 'Desafío inválido o expirado.');
      const acc = db.prepare('SELECT * FROM accounts WHERE alias = ? AND is_system = 0').get(alias) as AccountRow | undefined;
      if (!acc || typeof signature !== 'string' || !verifyCanonicalPayload({ action: 'login', alias, nonce }, signature, acc.ml_dsa_public_key)) {
        throw new HttpError(401, 'Firma ML-DSA-65 rechazada.');
      }
      db.prepare('DELETE FROM auth_challenges WHERE nonce = ?').run(nonce);
      res.json({ token: signSessionToken(acc.id), account: serializeAccount(acc) });
    })
  );

  // --- Workspace -----------------------------------------------------------
  app.get('/api/me', requireAuth, route((req, res) => {
    res.json(buildWorkspace(req.account!));
  }));

  app.get('/api/market/rates', (_req, res) => {
    res.json(getCryptoMarketRates());
  });

  // --- Direcciones de bóveda -------------------------------------------------
  // H_guardian de cada slot. El cliente arma el script localmente; el servidor nunca ve las llaves.
  app.get('/api/vault/guardian-hashes', requireAuth, route((req, res) => {
    const from = Number(req.query.from);
    const count = Number(req.query.count);
    if (!Number.isInteger(from) || from < 0 || from > 1_000_000 || !Number.isInteger(count) || count < 1 || count > 50) {
      throw new HttpError(400, 'Rango de slots inválido.');
    }
    const gk = getGuardian(req.account!.id);
    const hashes = Array.from({ length: count }, (_, i) => ({
      slot: from + i,
      guardianHashHex: guardianHashFor(gk.guardian_seed_hex, req.account!.id, from + i),
    }));
    res.json({ hashes });
  }));

  app.post('/api/vault/addresses', requireAuth, route(async (req, res) => {
    const acc = req.account!;
    const entries = req.body?.entries;
    if (!Array.isArray(entries) || entries.length === 0 || entries.length > 50) throw new HttpError(400, 'Lista de direcciones inválida.');
    const clean = entries.map((e: Record<string, unknown>) => ({
      slot: Number(e.slot),
      address: String(e.address),
      multisigN: Number(e.multisigN),
    }));
    for (const e of clean) {
      if (!Number.isInteger(e.slot) || e.slot < 0 || !isWshAddress(e.address) || !TIERS.includes(e.multisigN)) {
        throw new HttpError(400, 'Entrada de dirección inválida.');
      }
    }
    checkAction(acc, req.body.signedPayload, req.body.signature, 'register_addresses', {
      entriesDigest: await sha256Hex(canonicalJson(clean)),
    });
    const now = new Date().toISOString();
    db.transaction(() => {
      for (const e of clean) {
        try {
          db.prepare(
            `INSERT INTO vault_addresses (address, account_id, slot, multisig_n, status, created_at) VALUES (?, ?, ?, ?, 'free', ?)`
          ).run(e.address, acc.id, e.slot, e.multisigN, now);
        } catch {
          throw new HttpError(409, `El slot ${e.slot} o su dirección ya estaban registrados.`);
        }
      }
      const maxSlot = Math.max(...clean.map((e) => e.slot));
      db.prepare('UPDATE accounts SET next_slot = MAX(next_slot, ?) WHERE id = ?').run(maxSlot + 1, acc.id);
      if (!freshAccount(acc.id).receive_address) pinNextReceiveAddress(acc.id);
    })();
    creditGenesisIfNeeded(acc.id);
    res.status(201).json({ registered: clean.length, freeAddresses: freeAddressCount(acc.id) });
  }));

  // Kit de recuperación: lo necesario (junto con la semilla) para reconstruir cada script sin el servidor.
  app.get('/api/vault/kit', requireAuth, route((req, res) => {
    const gk = getGuardian(req.account!.id);
    const rows = db
      .prepare('SELECT * FROM vault_addresses WHERE account_id = ? ORDER BY slot ASC')
      .all(req.account!.id) as VaultAddressRow[];
    res.json({
      csvBlocks: RECOVERY_CSV_BLOCKS,
      slots: rows.map((r) => ({
        slot: r.slot,
        multisigN: r.multisig_n,
        address: r.address,
        status: r.status,
        guardianHashHex: guardianHashFor(gk.guardian_seed_hex, req.account!.id, r.slot),
      })),
    });
  }));

  app.post('/api/vault/rotate-receive', requireAuth, route((req, res) => {
    const acc = req.account!;
    checkAction(acc, req.body?.signedPayload, req.body?.signature, 'rotate_receive');
    db.transaction(() => {
      if (acc.receive_address) {
        db.prepare(`UPDATE vault_addresses SET status = 'retired' WHERE address = ? AND status = 'pinned'`).run(acc.receive_address);
      }
      pinNextReceiveAddress(acc.id);
    })();
    res.json({ btcReceiveAddress: freshAccount(acc.id).receive_address });
  }));

  // --- Directorio ----------------------------------------------------------
  app.get('/api/directory/lookup', requireAuth, route((req, res) => {
    const q = String(req.query.q || '').trim();
    if (!q) throw new HttpError(400, 'Ingresá un alias o dirección.');
    let target = db.prepare('SELECT * FROM accounts WHERE alias = ? AND id != ?').get(normalizeAlias(q), req.account!.id) as AccountRow | undefined;
    if (!target) {
      const addr = db.prepare('SELECT account_id FROM vault_addresses WHERE address = ?').get(q) as { account_id: string } | undefined;
      if (addr && addr.account_id !== req.account!.id) target = freshAccount(addr.account_id);
    }
    if (!target) throw new HttpError(404, 'Destinatario no encontrado.');
    res.json(contactOf(target));
  }));

  // Reserva una dirección nueva del destinatario (o propia, para el vuelto). Nunca se reutiliza.
  app.post('/api/directory/reserve-address', requireAuth, route((req, res) => {
    const sender = req.account!;
    if (hitLimit(`reserve:${sender.id}`, 60, 60 * 60_000)) throw new HttpError(429, 'Demasiadas reservas de direcciones.');
    const alias = normalizeAlias(String(req.body?.alias || ''));
    const target = db.prepare('SELECT * FROM accounts WHERE alias = ?').get(alias) as AccountRow | undefined;
    if (!target || target.alias === 'minero.privado.ar') throw new HttpError(404, 'Destinatario no encontrado.');
    const row = db
      .prepare(`SELECT * FROM vault_addresses WHERE account_id = ? AND status = 'free' ORDER BY slot ASC LIMIT 1`)
      .get(target.id) as VaultAddressRow | undefined;
    if (!row) {
      throw new HttpError(
        409,
        target.id === sender.id
          ? 'No te quedan direcciones libres: recargá la app para generar más.'
          : 'El destinatario no tiene direcciones libres; pedile que abra Q-Pay para generar más.'
      );
    }
    db.prepare(`UPDATE vault_addresses SET status = 'reserved', reserved_by = ? WHERE address = ?`).run(sender.id, row.address);
    if (target.is_system) topUpSystemAddresses(target.id);
    res.json({ address: row.address, alias: target.alias, slot: target.id === sender.id ? row.slot : undefined });
  }));

  // --- Política --------------------------------------------------------------
  app.post('/api/security/mode', requireAuth, route((req, res) => {
    const acc = req.account!;
    const { securityMode, defaultMultisigN, signedPayload, signature } = req.body ?? {};
    if (securityMode !== undefined) {
      if (!['NORMAL', 'WARNING', 'QUANTUM_ALERT'].includes(securityMode)) throw new HttpError(400, 'Modo inválido.');
      checkAction(acc, signedPayload, signature, 'set_security_mode', { securityMode });
      db.prepare('UPDATE accounts SET security_mode = ? WHERE id = ?').run(securityMode as SecurityMode, acc.id);
    } else {
      const tier = parseTier(defaultMultisigN);
      checkAction(acc, signedPayload, signature, 'set_multisig_tier', { defaultMultisigN: tier });
      db.prepare('UPDATE accounts SET default_multisig_n = ? WHERE id = ?').run(tier, acc.id);
    }
    const fresh = freshAccount(acc.id);
    res.json({ securityMode: fresh.security_mode, defaultMultisigN: fresh.default_multisig_n });
  }));

  // --- Gasto con el Guardián ---------------------------------------------------
  app.post('/api/btc/spend', requireAuth, route(async (req, res) => {
    const sender = req.account!;
    const body = req.body ?? {};
    let tx: ReturnType<typeof parseTx>;
    try {
      tx = parseTx(String(body.unsignedTxHex || ''));
    } catch {
      throw new HttpError(400, 'Transacción sin firmar inválida.');
    }
    const txid = tx.id;
    checkAction(sender, body.signedPayload, body.signature, 'btc_spend', { txid });

    const gk = getGuardian(sender.id);
    let witnesses: InputWitnessPayload[];
    try {
      const opened = JSON.parse(await decapsulateMemo(body.envelope, gk.ml_kem_secret_key)) as { inputs: InputWitnessPayload[] };
      witnesses = opened.inputs;
    } catch {
      throw new HttpError(400, 'No se pudo abrir el sobre ML-KEM-768 para el Guardián.');
    }
    if (!Array.isArray(witnesses) || witnesses.length !== tx.inputsLength) throw new HttpError(400, 'Faltan datos de firma por entrada.');

    const rows = resolveInputs(sender, tx);
    const outputs = decodeOutputs(tx);
    const mode = sender.security_mode;

    // Política 1: en crisis, los UTXOs ocultos quedan congelados.
    if (mode === 'QUANTUM_ALERT' && rows.some((r) => !r.exposed)) {
      throw new HttpError(403, 'Modo Crisis: los UTXOs ocultos están congelados. Solo se pueden barrer los expuestos.');
    }
    // Política 2: en alerta o crisis, solo se puede mover hacia la propia bóveda.
    if (mode !== 'NORMAL' && outputs.some((o) => o.owner?.account_id !== sender.id)) {
      throw new HttpError(403, `Modo ${mode}: solo se permiten movimientos hacia tu propia bóveda.`);
    }
    // Política 3: los UTXOs que comparten dirección se gastan juntos (gastar uno revela el script del otro).
    const inputIds = new Set(rows.map((r) => r.id));
    for (const addr of new Set(rows.map((r) => r.address))) {
      const siblings = db.prepare(`SELECT id FROM utxos WHERE account_id = ? AND address = ? AND status = 'virgin'`).all(sender.id, addr) as Array<{ id: string }>;
      if (siblings.some((s) => !inputIds.has(s.id))) {
        throw new HttpError(400, 'Hay otro UTXO en la misma dirección: tienen que gastarse juntos.');
      }
    }
    const totalIn = rows.reduce((s, r) => s + r.amount_sats, 0);
    const totalOut = outputs.reduce((s, o) => s + o.amountSats, 0);
    const feeSats = totalIn - totalOut;
    if (feeSats <= 0) throw new HttpError(400, 'Las salidas superan a las entradas.');
    // Política 4: anti-consolidación (no juntar varias direcciones si una sola alcanza).
    // Lo que realmente hace falta es lo que sale a terceros + fee; el vuelto propio no cuenta.
    const groups = new Set(rows.map((r) => r.address));
    if (groups.size > 1 && rows.some((r) => !r.exposed)) {
      const ownOut = outputs
        .filter((o) => (db.prepare('SELECT account_id FROM vault_addresses WHERE address = ?').get(o.address) as { account_id: string } | undefined)?.account_id === sender.id)
        .reduce((s, o) => s + o.amountSats, 0);
      const needed = totalOut - ownOut + feeSats;
      const hidden = db.prepare(`SELECT address, SUM(amount_sats) AS t FROM utxos WHERE account_id = ? AND status = 'virgin' AND exposed = 0 GROUP BY address`).all(sender.id) as Array<{ t: number }>;
      if (hidden.some((g) => g.t >= needed)) {
        throw new HttpError(400, 'Anti-consolidación: una sola dirección de tu bóveda alcanza para este pago.');
      }
    }

    // El Guardián agrega su secreto solo después de validar todo lo anterior.
    rows.forEach((r, i) => {
      const w = witnesses[i];
      if (r.script_type === 'pq_vault') {
        if (w?.kind !== 'vault') throw new HttpError(400, `Entrada #${i}: se esperaba firma de bóveda.`);
        tx.updateInput(i, {
          finalScriptWitness: guardianPathWitness(
            w.sigsHex.map(fromHex),
            fromHex(w.userSecretHex),
            guardianSecretFor(gk.guardian_seed_hex, sender.id, r.slot),
            fromHex(w.witnessScriptHex)
          ),
        });
      } else {
        if (w?.kind !== 'p2tr') throw new HttpError(400, `Entrada #${i}: se esperaba firma Taproot.`);
        tx.updateInput(i, { finalScriptWitness: [fromHex(w.sigHex)] });
      }
    });
    const prevouts: Prevout[] = rows.map((r) => ({
      address: r.address,
      amountSats: r.amount_sats,
      kind: r.script_type === 'pq_vault' ? 'vault' : 'p2tr',
    }));
    let check: ReturnType<typeof verifyTransaction>;
    try {
      check = verifyTransaction(tx, prevouts);
    } catch (err) {
      throw new HttpError(400, err instanceof Error ? err.message : 'Transacción inválida.');
    }
    const feeRate = feeSats / check.vsize;
    if (feeRate < 1 || feeRate > MAX_FEE_RATE) throw new HttpError(400, `Fee fuera de rango (${feeRate.toFixed(1)} sat/vB).`);

    const seal = await sealAndVerifyMinerTunnel(tx.hex, prevouts, sender.alias);
    const external = outputs.filter((o) => o.owner?.account_id !== sender.id);
    const recipientOwner = external.find((o) => o.owner)?.owner;
    const recipient = recipientOwner ? freshAccount(recipientOwner.account_id) : null;
    const sentSats = external.reduce((s, o) => s + o.amountSats, 0);

    commitSpend({
      rows,
      txid,
      outputs,
      ledger: {
        tx_type: external.length === 0 ? 'btc_self_rotation' : 'btc_single_use',
        sender_id: sender.id,
        recipient_id: recipient?.id ?? (external.length ? 'external.btc' : sender.id),
        sender_alias: sender.alias,
        recipient_alias: recipient?.alias ?? (external.length ? external[0].address : `${sender.alias} (rotación)`),
        asset: 'BTC',
        amount: external.length ? sentSats : totalOut,
        btc_txid: txid,
        btc_raw_hex: tx.hex,
        fee_sats: feeSats,
        co_signed_by_guardian: rows.some((r) => r.script_type === 'pq_vault') ? 1 : 0,
        broadcast_mode: 'private_pool',
        miner_tunnel_ciphertext: seal.minerTunnelCiphertext,
        miner_tunnel_iv: seal.minerTunnelIv,
        miner_tunnel_encrypted_tx: seal.minerTunnelEncryptedTx,
        miner_pool_alias: seal.minerPoolAlias,
        miner_receipt_signature: seal.minerReceiptSignature,
        miner_receipt_pubkey: seal.minerReceiptPubkey,
        miner_receipt_payload_json: seal.minerReceiptPayloadJson,
        ml_dsa_signature: body.signature,
        sender_ml_dsa_public_key: sender.ml_dsa_public_key,
        signed_payload_json: canonicalJson(body.signedPayload),
        ...(recipient ? memoFields(body) : {}),
      },
    });
    res.status(201).json({ txid, feeSats, sentSats });
  }));

  // --- Rescate sin Guardián (rama CSV) ----------------------------------------
  // Simula que el usuario envía directo a un minero una tx ya completa. El Guardián no participa.
  app.post('/api/btc/recovery-broadcast', requireAuth, route(async (req, res) => {
    const sender = req.account!;
    let tx: ReturnType<typeof parseTx>;
    try {
      tx = parseTx(String(req.body?.txHex || ''));
    } catch {
      throw new HttpError(400, 'Transacción inválida.');
    }
    checkAction(sender, req.body?.signedPayload, req.body?.signature, 'btc_recovery', { txid: tx.id });
    const rows = resolveInputs(sender, tx);
    if (rows.some((r) => r.script_type !== 'pq_vault')) throw new HttpError(400, 'El rescate CSV solo aplica a UTXOs de bóveda.');
    const height = chainHeight();
    const prevouts: Prevout[] = rows.map((r) => ({
      address: r.address,
      amountSats: r.amount_sats,
      kind: 'vault',
      ageBlocks: height - r.confirmed_height,
    }));
    let check: ReturnType<typeof verifyTransaction>;
    try {
      check = verifyTransaction(tx, prevouts);
    } catch (err) {
      throw new HttpError(400, err instanceof Error ? err.message : 'Transacción inválida.');
    }
    if (check.inputs.some((i) => i.path !== 'recovery')) throw new HttpError(400, 'Todas las entradas deben usar la rama de rescate.');
    if (check.feeSats <= 0 || check.feeSats / check.vsize > MAX_FEE_RATE) throw new HttpError(400, 'Fee inválido.');
    const outputs = decodeOutputs(tx);
    const seal = await sealAndVerifyMinerTunnel(tx.hex, prevouts, sender.alias);
    commitSpend({
      rows,
      txid: tx.id,
      outputs,
      ledger: {
        tx_type: 'vault_recovery',
        sender_id: sender.id,
        recipient_id: sender.id,
        sender_alias: sender.alias,
        recipient_alias: `${sender.alias} (rescate CSV)`,
        asset: 'BTC',
        amount: check.totalOut,
        btc_txid: tx.id,
        btc_raw_hex: tx.hex,
        fee_sats: check.feeSats,
        broadcast_mode: 'private_pool',
        miner_tunnel_ciphertext: seal.minerTunnelCiphertext,
        miner_tunnel_iv: seal.minerTunnelIv,
        miner_tunnel_encrypted_tx: seal.minerTunnelEncryptedTx,
        miner_pool_alias: seal.minerPoolAlias,
        miner_receipt_signature: seal.minerReceiptSignature,
        miner_receipt_pubkey: seal.minerReceiptPubkey,
        miner_receipt_payload_json: seal.minerReceiptPayloadJson,
        ml_dsa_signature: req.body.signature,
        sender_ml_dsa_public_key: sender.ml_dsa_public_key,
        signed_payload_json: canonicalJson(req.body.signedPayload),
      },
    });
    res.status(201).json({ txid: tx.id, feeSats: check.feeSats });
  }));

  // --- Sismógrafo ---------------------------------------------------------------
  app.get('/api/seismograph', requireAuth, route((req, res) => {
    const acc = req.account!;
    const level = accountLevel(acc.id);
    const ladder = db.prepare(`SELECT * FROM canaries WHERE kind = 'ladder' AND status != 'retired' ORDER BY rung_bits ASC`).all() as CanaryRow[];
    const personal = db.prepare(`SELECT * FROM canaries WHERE kind = 'personal' AND account_id = ? AND status != 'retired' ORDER BY armed_at DESC`).all(acc.id) as CanaryRow[];
    const policy = db.prepare('SELECT * FROM auto_policies WHERE account_id = ?').get(acc.id) as AutoPolicyRow | undefined;
    const sweep = db.prepare(`SELECT * FROM presigned_sweeps WHERE account_id = ? AND status != 'replaced' ORDER BY created_at DESC LIMIT 1`).get(acc.id) as PresignedSweepRow | undefined;
    const sweepInputs = sweep ? (JSON.parse(sweep.input_ids_json) as string[]) : [];
    const exposed = db.prepare(`SELECT id, amount_sats FROM utxos WHERE account_id = ? AND status = 'virgin' AND script_type = 'p2tr_exposed'`).all(acc.id) as Array<{ id: string; amount_sats: number }>;
    const status = sweep ? sweepStatus(sweep) : null;
    const covered = status === 'held' ? new Set(sweepInputs) : new Set<string>();
    const events = db
      .prepare(`SELECT * FROM seismic_events WHERE account_id IS NULL OR account_id = ? ORDER BY created_at DESC LIMIT 20`)
      .all(acc.id) as SeismicEventRow[];
    res.json({
      level,
      label: LEVEL_LABELS[level],
      globalLevel: globalLevel(),
      personalTripped: personalTripped(acc.id),
      ladder: ladder.map(serializeCanary),
      personal: personal.map(serializeCanary),
      policy: policy ? { threshold: policy.threshold, targetMode: policy.target_mode, createdAt: policy.created_at } : null,
      sweep: sweep
        ? { id: sweep.id, txid: sweep.txid, status, inputCount: sweepInputs.length, createdAt: sweep.created_at, broadcastAt: sweep.broadcast_at }
        : null,
      exposedUncovered: exposed.filter((e) => !covered.has(e.id)).length,
      events: events.map((e) => ({ id: e.id, canaryId: e.canary_id, level: e.level, detail: e.detail, personal: Boolean(e.account_id), createdAt: e.created_at })),
    });
  }));

  app.post('/api/seismograph/policy', requireAuth, route(async (req, res) => {
    const acc = req.account!;
    const { threshold, targetMode, signedPayload, signature } = req.body ?? {};
    if (threshold === null) {
      checkAction(acc, signedPayload, signature, 'clear_auto_policy');
      db.prepare('DELETE FROM auto_policies WHERE account_id = ?').run(acc.id);
      res.json({ policy: null, responses: [] });
      return;
    }
    if (![1, 2, 3].includes(threshold)) throw new HttpError(400, 'Umbral inválido (1 a 3).');
    if (!['WARNING', 'QUANTUM_ALERT'].includes(targetMode)) throw new HttpError(400, 'Modo de respuesta inválido.');
    checkAction(acc, signedPayload, signature, 'set_auto_policy', { threshold, targetMode });
    db.prepare(
      `INSERT INTO auto_policies (account_id, threshold, target_mode, ml_dsa_signature, signed_payload_json, created_at)
       VALUES (?, ?, ?, ?, ?, ?)
       ON CONFLICT(account_id) DO UPDATE SET threshold = excluded.threshold, target_mode = excluded.target_mode,
         ml_dsa_signature = excluded.ml_dsa_signature, signed_payload_json = excluded.signed_payload_json, created_at = excluded.created_at`
    ).run(acc.id, threshold, targetMode, signature, canonicalJson(signedPayload), new Date().toISOString());
    // Si el nivel actual ya supera el umbral, la política actúa de inmediato.
    const responses = await runAutoResponse(acc.id);
    res.json({ policy: { threshold, targetMode }, responses });
  }));

  app.post('/api/seismograph/canary/arm', requireAuth, route((req, res) => {
    const acc = req.account!;
    const address = String(req.body?.address || '');
    const derivationIndex = Number(req.body?.derivationIndex);
    let isTr = false;
    try {
      isTr = Address().decode(address).type === 'tr';
    } catch {
      isTr = false;
    }
    if (!isTr) throw new HttpError(400, 'El canario tiene que ser una dirección Taproot.');
    if (!Number.isInteger(derivationIndex) || derivationIndex < 0 || derivationIndex > 999) throw new HttpError(400, 'Índice inválido.');
    const prev = db.prepare(`SELECT MAX(derivation_index) AS m FROM canaries WHERE kind = 'personal' AND account_id = ?`).get(acc.id) as { m: number | null };
    if (prev.m !== null && derivationIndex <= prev.m) throw new HttpError(400, 'Cada canario usa un índice nuevo (no se reutilizan llaves).');
    checkAction(acc, req.body?.signedPayload, req.body?.signature, 'arm_canary', { address, derivationIndex });
    const id = `can_${crypto.randomUUID()}`;
    db.transaction(() => {
      // Re-armar = reconocer el disparo anterior y empezar con una llave nueva.
      db.prepare(`UPDATE canaries SET status = 'retired' WHERE kind = 'personal' AND account_id = ? AND status != 'retired'`).run(acc.id);
      db.prepare(
        `INSERT INTO canaries (id, kind, account_id, derivation_index, address, amount_sats, status, armed_at)
         VALUES (?, 'personal', ?, ?, ?, ?, 'armed', ?)`
      ).run(id, acc.id, derivationIndex, address, PERSONAL_CANARY_SATS, new Date().toISOString());
    })();
    res.status(201).json({ id, address });
  }));

  app.post('/api/seismograph/presign-sweep', requireAuth, route(async (req, res) => {
    const acc = req.account!;
    let tx: ReturnType<typeof parseTx>;
    try {
      tx = parseTx(String(req.body?.txHex || ''));
    } catch {
      throw new HttpError(400, 'Transacción inválida.');
    }
    checkAction(acc, req.body?.signedPayload, req.body?.signature, 'presign_sweep', { txid: tx.id });
    const rows = resolveInputs(acc, tx);
    if (rows.some((r) => r.script_type !== 'p2tr_exposed')) {
      throw new HttpError(400, 'El barrido presignado solo cubre UTXOs expuestos; los ocultos ya están a salvo en reposo.');
    }
    const outputs = decodeOutputs(tx);
    if (outputs.some((o) => o.owner?.account_id !== acc.id)) throw new HttpError(400, 'El barrido solo puede ir a direcciones de tu propia bóveda.');
    const prevouts: Prevout[] = rows.map((r) => ({ address: r.address, amountSats: r.amount_sats, kind: 'p2tr' }));
    let check: ReturnType<typeof verifyTransaction>;
    try {
      check = verifyTransaction(tx, prevouts);
    } catch (err) {
      throw new HttpError(400, err instanceof Error ? err.message : 'Transacción inválida.');
    }
    const feeRate = check.feeSats / check.vsize;
    if (feeRate < 1 || feeRate > MAX_FEE_RATE) throw new HttpError(400, `Fee fuera de rango (${feeRate.toFixed(1)} sat/vB).`);
    const id = `swp_${crypto.randomUUID()}`;
    db.transaction(() => {
      db.prepare(`UPDATE presigned_sweeps SET status = 'replaced' WHERE account_id = ? AND status IN ('held', 'stale')`).run(acc.id);
      db.prepare(
        `INSERT INTO presigned_sweeps (id, account_id, txid, tx_hex, input_ids_json, ml_dsa_signature, signed_payload_json, status, created_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, 'held', ?)`
      ).run(id, acc.id, tx.id, tx.hex, JSON.stringify(rows.map((r) => r.id)), req.body.signature, canonicalJson(req.body.signedPayload), new Date().toISOString());
    })();
    // Si la alarma ya está activa para esta cuenta, el barrido sale ahora mismo.
    const responses = await runAutoResponse(acc.id);
    res.status(201).json({ id, txid: tx.id, inputCount: rows.length, feeSats: check.feeSats, broadcastNow: Boolean(responses[0]?.sweepTxid) });
  }));

  // Simulación (demo): un tercero mueve un canario. En producción esto lo detecta el monitor on-chain.
  app.post('/api/seismograph/simulate-trip', requireAuth, route(async (req, res) => {
    const acc = req.account!;
    if (hitLimit(`trip:${acc.id}`, 10, 60_000)) throw new HttpError(429, 'Demasiadas simulaciones. Esperá un minuto.');
    const c = db.prepare('SELECT * FROM canaries WHERE id = ?').get(String(req.body?.canaryId || '')) as CanaryRow | undefined;
    if (!c || c.status !== 'armed') throw new HttpError(404, 'Canario no encontrado o ya disparado.');
    if (c.kind === 'personal' && c.account_id !== acc.id) throw new HttpError(403, 'Ese canario no es tuyo.');
    const txid = randomTxidHex();
    const level: SeismicLevel = c.kind === 'personal' ? 3 : (serializeCanary(c).impliedLevel as SeismicLevel);
    db.prepare(`UPDATE canaries SET status = 'tripped', tripped_at = ?, tripped_txid = ? WHERE id = ? AND status = 'armed'`).run(new Date().toISOString(), txid, c.id);
    recordEvent(
      c.id,
      c.kind === 'personal' ? acc.id : null,
      level,
      c.kind === 'personal'
        ? 'Se movió tu canario personal sin tu firma: semilla filtrada o llave rota.'
        : `Se movió el peldaño de ${c.rung_bits} bits de la escalera global.`
    );
    const responses = await runAutoResponse(c.kind === 'personal' ? acc.id : undefined);
    const mine = responses.find((r) => r.accountId === acc.id) ?? null;
    res.json({ level: accountLevel(acc.id), triggeredAccounts: responses.length, myResponse: mine });
  }));

  app.post('/api/seismograph/rearm', requireAuth, route((req, res) => {
    if (!rearmLadderRung(String(req.body?.canaryId || ''))) throw new HttpError(400, 'Solo se re-arman peldaños de la escalera ya disparados.');
    res.json({ globalLevel: globalLevel() });
  }));

  // --- Depósitos simulados -----------------------------------------------------
  app.post('/api/faucet/receive', requireAuth, route(async (req, res) => {
    const acc = req.account!;
    const sofia = getSystemAccount('sofia.qpay.ar')!;
    const now = new Date().toISOString();
    const txid = randomTxidHex();
    let address: string;
    let amount: number;
    if (req.body?.simulateExposedTaproot) {
      address = String(req.body.taprootAddress || '');
      const idx = Number(req.body.derivationIndex);
      let ok = false;
      try {
        ok = Address().decode(address).type === 'tr';
      } catch {
        ok = false;
      }
      if (!ok || !Number.isInteger(idx) || idx < 900 || idx > 999) throw new HttpError(400, 'Dirección Taproot de demo inválida.');
      amount = 65_000;
      db.prepare(
        `INSERT INTO utxos (id, account_id, txid, vout, address, script_type, slot, multisig_n, amount_sats, status, exposed, confirmed_height, created_at)
         VALUES (?, ?, ?, 0, ?, 'p2tr_exposed', ?, 1, ?, 'virgin', 1, ?, ?)`
      ).run(`utxo_${crypto.randomUUID()}`, acc.id, txid, address, idx, amount, chainHeight(), now);
    } else {
      const fresh = freshAccount(acc.id);
      if (!fresh.receive_address) throw new HttpError(409, 'No tenés direcciones libres; recargá la app.');
      address = fresh.receive_address;
      amount = 150_000;
      const row = db.prepare('SELECT * FROM vault_addresses WHERE address = ?').get(address) as VaultAddressRow;
      db.transaction(() => creditVaultOutput(row, txid, 0, amount))();
    }
    const payload = { action: 'btc_inbound', alias: sofia.account.alias, recipientAlias: acc.alias, address, amountSats: amount, txid, ts: Date.now() };
    const enc = await encapsulateMemo(`Depósito de ${amount} sats en ${address}`, acc.ml_kem_public_key);
    insertLedger({
      tx_type: 'btc_inbound',
      sender_id: sofia.account.id,
      recipient_id: acc.id,
      sender_alias: sofia.account.alias,
      recipient_alias: acc.alias,
      asset: 'BTC',
      amount,
      btc_txid: txid,
      ml_dsa_signature: signCanonicalPayload(payload, sofia.keys.ml_dsa_secret_key),
      sender_ml_dsa_public_key: sofia.account.ml_dsa_public_key,
      signed_payload_json: canonicalJson(payload),
      ml_kem_ciphertext: enc.mlKemCiphertextB64,
      memo_iv: enc.ivB64,
      encrypted_memo: enc.encryptedMemoB64,
      created_at: now,
    });
    res.status(201).json({ txid, sats: amount, address });
  }));

  // --- Riel simulado Lightning / USDC (no es postcuántico: usa secp256k1 en la realidad) ----
  app.post('/api/transfers', requireAuth, route((req, res) => {
    const sender = req.account!;
    const { recipientAlias, asset, amount, kind, signedPayload, signature } = req.body ?? {};
    if (asset !== 'LN' && asset !== 'USDC') throw new HttpError(400, 'Activo inválido.');
    const clean = asset === 'LN' ? Math.round(Number(amount)) : Math.round(Number(amount) * 100) / 100;
    if (!Number.isFinite(clean) || clean <= 0) throw new HttpError(400, 'Monto inválido.');
    const txType = kind === 'qr_pay' ? 'qr_pay' : asset === 'LN' ? 'lightning_pay' : 'usdc_send';
    const recipient = db.prepare('SELECT * FROM accounts WHERE alias = ? AND id != ?').get(normalizeAlias(String(recipientAlias || '')), sender.id) as AccountRow | undefined;
    if (!recipient) throw new HttpError(404, 'Destinatario no encontrado.');
    checkAction(sender, signedPayload, signature, 'transfer', { asset, amount: clean, recipientAlias: recipient.alias, kind: txType });
    const col = asset === 'LN' ? 'lightning_sats' : 'usdc_balance';
    db.transaction(() => {
      const changed = db.prepare(`UPDATE accounts SET ${col} = ${col} - ? WHERE id = ? AND ${col} >= ?`).run(clean, sender.id, clean).changes;
      if (changed !== 1) throw new HttpError(400, 'Saldo insuficiente.');
      db.prepare(`UPDATE accounts SET ${col} = ${col} + ? WHERE id = ?`).run(clean, recipient.id);
      insertLedger({
        tx_type: txType,
        sender_id: sender.id,
        recipient_id: recipient.id,
        sender_alias: sender.alias,
        recipient_alias: recipient.alias,
        asset,
        amount: clean,
        ml_dsa_signature: signature,
        sender_ml_dsa_public_key: sender.ml_dsa_public_key,
        signed_payload_json: canonicalJson(signedPayload),
        ...memoFields(req.body),
      });
    })();
    res.status(201).json({ ok: true });
  }));

  app.post('/api/swap', requireAuth, route((req, res) => {
    const acc = req.account!;
    const { direction, amount, signedPayload, signature } = req.body ?? {};
    if (direction !== 'LN_TO_USDC' && direction !== 'USDC_TO_LN') throw new HttpError(400, 'Dirección de swap inválida.');
    const num = direction === 'LN_TO_USDC' ? Math.round(Number(amount)) : Math.round(Number(amount) * 100) / 100;
    if (!Number.isFinite(num) || num <= 0) throw new HttpError(400, 'Monto inválido.');
    checkAction(acc, signedPayload, signature, 'crypto_swap', { direction, amount: num });
    const rates = getCryptoMarketRates();
    db.transaction(() => {
      if (direction === 'LN_TO_USDC') {
        const usdcOut = Number((num * rates.satUsd).toFixed(2));
        if (usdcOut <= 0) throw new HttpError(400, 'Monto demasiado chico.');
        const ok = db.prepare('UPDATE accounts SET lightning_sats = lightning_sats - ?, usdc_balance = usdc_balance + ? WHERE id = ? AND lightning_sats >= ?').run(num, usdcOut, acc.id, num).changes;
        if (!ok) throw new HttpError(400, 'Saldo insuficiente.');
        insertLedger({
          tx_type: 'swap_btc_usdc', sender_id: acc.id, recipient_id: acc.id, sender_alias: acc.alias, recipient_alias: 'dex.qpay.ar',
          asset: 'LN', amount: num, secondary_asset: 'USDC', secondary_amount: usdcOut, btc_usd_rate: rates.btcUsd,
          ml_dsa_signature: signature, sender_ml_dsa_public_key: acc.ml_dsa_public_key, signed_payload_json: canonicalJson(signedPayload),
        });
      } else {
        const satsOut = Math.round(num / rates.satUsd);
        const ok = db.prepare('UPDATE accounts SET usdc_balance = usdc_balance - ?, lightning_sats = lightning_sats + ? WHERE id = ? AND usdc_balance >= ?').run(num, satsOut, acc.id, num).changes;
        if (!ok) throw new HttpError(400, 'Saldo insuficiente.');
        insertLedger({
          tx_type: 'swap_usdc_btc', sender_id: acc.id, recipient_id: acc.id, sender_alias: acc.alias, recipient_alias: 'dex.qpay.ar',
          asset: 'USDC', amount: num, secondary_asset: 'LN', secondary_amount: satsOut, btc_usd_rate: rates.btcUsd,
          ml_dsa_signature: signature, sender_ml_dsa_public_key: acc.ml_dsa_public_key, signed_payload_json: canonicalJson(signedPayload),
        });
      }
    })();
    res.status(201).json({ rates });
  }));

  app.post('/api/btc/submarine-swap', requireAuth, route((req, res) => {
    const sender = req.account!;
    const { recipientAddress, sendSats, signedPayload, signature } = req.body ?? {};
    const sats = Math.round(Number(sendSats));
    if (!Number.isFinite(sats) || sats < 1000) throw new HttpError(400, 'El mínimo es 1.000 sats.');
    try {
      Address().decode(String(recipientAddress));
    } catch {
      throw new HttpError(400, 'Dirección Bitcoin inválida.');
    }
    checkAction(sender, signedPayload, signature, 'submarine_swap', { recipientAddress, sendSats: sats });
    const fee = Math.max(400, Math.round(sats * 0.005));
    const provider = getSystemAccount('satoshi.store.ar');
    db.transaction(() => {
      const ok = db.prepare('UPDATE accounts SET lightning_sats = lightning_sats - ? WHERE id = ? AND lightning_sats >= ?').run(sats + fee, sender.id, sats + fee).changes;
      if (!ok) throw new HttpError(400, 'Saldo Lightning insuficiente.');
      if (provider) db.prepare('UPDATE accounts SET lightning_sats = lightning_sats + ? WHERE id = ?').run(sats + fee, provider.account.id);
      insertLedger({
        tx_type: 'submarine_swap', sender_id: sender.id, recipient_id: 'ln-swap.qpay.ar', sender_alias: sender.alias,
        recipient_alias: `${String(recipientAddress).slice(0, 14)}… (Submarine Swap)`, asset: 'LN', amount: sats + fee,
        secondary_asset: 'BTC', secondary_amount: sats, btc_txid: randomTxidHex(),
        ml_dsa_signature: signature, sender_ml_dsa_public_key: sender.ml_dsa_public_key, signed_payload_json: canonicalJson(signedPayload),
      });
    })();
    res.status(201).json({ swapFeeSats: fee });
  }));

  // Cualquier ruta de API inexistente responde JSON (también dentro del canal sellado).
  app.use('/api', (_req, res) => {
    res.status(404).json({ error: 'No encontrado.' });
  });

  // --- Frontend --------------------------------------------------------------
  if (!isProd) {
    const { createServer } = await import('vite');
    const vite = await createServer({ server: { middlewareMode: true }, appType: 'spa' });
    app.use(vite.middlewares);
  } else {
    const distPath = path.resolve(process.cwd(), 'dist');
    app.use(express.static(distPath));
    app.get('*', (_req, res) => res.sendFile(path.join(distPath, 'index.html')));
  }

  const port = Number(process.env.PORT) || 3000;
  const host = process.env.HOST || '127.0.0.1';
  app.listen(port, host, () => {
    console.log(`Q-Pay AR escuchando en http://${host}:${port}`);
    console.log(`Identidad postcuántica del servidor: ${serverIdentity.fingerprint}`);
  });
}

startServer().catch((err) => {
  console.error('No se pudo iniciar Q-Pay AR:', err);
  process.exit(1);
});
