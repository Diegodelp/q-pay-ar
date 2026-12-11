import { apiRequest } from './api';
import { deriveCanaryTaprootAddress } from './btcHd';
import {
  buildAndSignSpend,
  fromHex,
  parseTx,
  deriveVaultAddress,
  DUST_SATS,
  estimateSpendVbytes,
  SpendInputSpec,
  VaultTier,
} from './pqVault';
import { canonicalJson, encapsulateMemo, sha256Hex, signAction } from './pqCrypto';
import { Account, DirectoryContact, SeismographState, UnlockedVaultSecrets, UtxoRecord } from '../types/wallet';

// Clave: sesión + slot (los slots se repiten entre cuentas).
const guardianHashCache = new Map<string, string>();

export function clearVaultClientCache() {
  guardianHashCache.clear();
}

async function guardianHashes(token: string, slots: number[]): Promise<Map<number, string>> {
  const key = (slot: number) => `${token}:${slot}`;
  const missing = [...new Set(slots)].filter((s) => !guardianHashCache.has(key(s))).sort((a, b) => a - b);
  let i = 0;
  while (i < missing.length) {
    const from = missing[i];
    let count = 1;
    while (i + count < missing.length && missing[i + count] === from + count && count < 50) count++;
    const res = await apiRequest<{ hashes: Array<{ slot: number; guardianHashHex: string }> }>(
      `/api/vault/guardian-hashes?from=${from}&count=${count}`,
      { token }
    );
    for (const h of res.hashes) guardianHashCache.set(key(h.slot), h.guardianHashHex);
    i += count;
  }
  return new Map(slots.map((s) => [s, guardianHashCache.get(key(s))!]));
}

/** Genera y registra direcciones nuevas de un solo uso. El servidor solo recibe las direcciones. */
export async function topUpAddresses(token: string, secrets: UnlockedVaultSecrets, account: Account, count = 20) {
  const slots = Array.from({ length: count }, (_, i) => account.nextSlot + i);
  const hashes = await guardianHashes(token, slots);
  const entries = slots.map((slot) => ({
    slot,
    address: deriveVaultAddress(secrets.mnemonic, slot, account.defaultMultisigN, hashes.get(slot)!).address,
    multisigN: account.defaultMultisigN,
  }));
  const auth = signAction(secrets.mlDsaSecretKeyB64, account.alias, 'register_addresses', {
    entriesDigest: await sha256Hex(canonicalJson(entries)),
  });
  await apiRequest('/api/vault/addresses', { method: 'POST', token, body: { entries, ...auth } });
}

export async function reserveAddress(token: string, alias: string): Promise<string> {
  const res = await apiRequest<{ address: string }>('/api/directory/reserve-address', {
    method: 'POST',
    token,
    body: { alias },
  });
  return res.address;
}

export function estimateFee(inputs: UtxoRecord[], outputs: number, feeRate: number, path: 'guardian' | 'recovery' = 'guardian') {
  const vb = estimateSpendVbytes(
    inputs.map((u) => ({ kind: u.scriptType === 'pq_vault' ? 'vault' : 'p2tr', multisigN: u.multisigN })),
    outputs,
    path
  );
  return Math.ceil(vb * feeRate);
}

async function toSpecs(token: string, inputs: UtxoRecord[]): Promise<SpendInputSpec[]> {
  const vaultSlots = inputs.filter((u) => u.scriptType === 'pq_vault').map((u) => u.derivationIndex);
  const hashes = await guardianHashes(token, vaultSlots);
  return inputs.map((u) => ({
    txid: u.txid,
    vout: u.vout,
    amountSats: u.amountSats,
    kind: u.scriptType === 'pq_vault' ? 'vault' : 'p2tr',
    slot: u.derivationIndex,
    multisigN: u.multisigN,
    guardianHashHex: u.scriptType === 'pq_vault' ? hashes.get(u.derivationIndex) : undefined,
  }));
}

/**
 * Gasto por la rama normal. El navegador firma y arma todo excepto el secreto del Guardián;
 * las firmas y el secreto del usuario viajan encapsulados con ML-KEM-768 para el Guardián.
 */
export async function spendWithGuardian(params: {
  token: string;
  secrets: UnlockedVaultSecrets;
  account: Account;
  inputs: UtxoRecord[];
  destination: { address: string; amountSats: number } | null;
  feeRate: number;
  memo?: { text: string; contact: DirectoryContact };
}) {
  const { token, secrets, account, inputs, destination, feeRate } = params;
  const totalIn = inputs.reduce((s, u) => s + u.amountSats, 0);
  const outputs: Array<{ address: string; amountSats: number }> = [];
  if (destination) outputs.push(destination);
  const sent = destination?.amountSats ?? 0;

  // Vuelto (o barrido completo) siempre a una dirección propia nueva.
  let fee = estimateFee(inputs, outputs.length + 1, feeRate);
  let change = totalIn - sent - fee;
  if (change >= DUST_SATS) {
    outputs.push({ address: await reserveAddress(token, account.alias), amountSats: change });
  } else {
    fee = estimateFee(inputs, Math.max(outputs.length, 1), feeRate);
    change = 0;
    if (outputs.length === 0) throw new Error('El saldo no alcanza para cubrir el fee.');
    if (totalIn - sent < fee) throw new Error('Saldo insuficiente para envío + fee.');
  }

  const built = buildAndSignSpend({
    mnemonic: secrets.mnemonic,
    inputs: await toSpecs(token, inputs),
    outputs,
    path: 'guardian',
  });
  const envelope = await encapsulateMemo(JSON.stringify({ inputs: built.inputWitnesses }), account.guardianMlKemPublicKey);
  const auth = signAction(secrets.mlDsaSecretKeyB64, account.alias, 'btc_spend', { txid: built.txid });
  let memoFields = {};
  if (params.memo) {
    const enc = await encapsulateMemo(params.memo.text, params.memo.contact.mlKemPublicKey);
    memoFields = { mlKemCiphertext: enc.mlKemCiphertextB64, memoIv: enc.ivB64, encryptedMemo: enc.encryptedMemoB64 };
  }
  return apiRequest<{ txid: string; feeSats: number; sentSats: number }>('/api/btc/spend', {
    method: 'POST',
    token,
    body: { unsignedTxHex: built.unsignedTxHex, envelope, ...auth, ...memoFields },
  });
}

/** Rescate sin Guardián (rama CSV): la transacción se arma completa en el navegador. */
export async function recoverWithoutGuardian(params: {
  token: string;
  secrets: UnlockedVaultSecrets;
  account: Account;
  inputs: UtxoRecord[];
  destinationAddress: string;
  feeRate: number;
  csvBlocks: number;
}) {
  const { token, secrets, account, inputs, destinationAddress, feeRate, csvBlocks } = params;
  const totalIn = inputs.reduce((s, u) => s + u.amountSats, 0);
  const fee = estimateFee(inputs, 1, feeRate, 'recovery');
  if (totalIn - fee < DUST_SATS) throw new Error('El saldo no alcanza para cubrir el fee.');
  const built = buildAndSignSpend({
    mnemonic: secrets.mnemonic,
    inputs: await toSpecs(token, inputs),
    outputs: [{ address: destinationAddress, amountSats: totalIn - fee }],
    path: 'recovery',
    csvBlocks,
  });
  const auth = signAction(secrets.mlDsaSecretKeyB64, account.alias, 'btc_recovery', { txid: built.txid });
  return apiRequest<{ txid: string; feeSats: number }>('/api/btc/recovery-broadcast', {
    method: 'POST',
    token,
    body: { txHex: built.fullTxHex, ...auth },
  });
}

export async function downloadRecoveryKit(token: string, account: Account) {
  const kit = await apiRequest<{ csvBlocks: number; slots: unknown[] }>('/api/vault/kit', { token });
  const payload = {
    format: 'qpay-ar-vault-kit-v3',
    alias: account.alias,
    note:
      'Con tu semilla BIP-39 y este archivo podés reconstruir cada script y gastar por la rama de rescate (CSV) sin el Guardián. Volvé a descargarlo cuando generes direcciones nuevas.',
    encryptedVaultBlob: account.encryptedVaultBlob,
    csvBlocks: kit.csvBlocks,
    slots: kit.slots,
    exportedAt: new Date().toISOString(),
  };
  const blob = new Blob([JSON.stringify(payload, null, 2)], { type: 'application/json' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = `${account.alias}.qpaykey`;
  a.click();
  URL.revokeObjectURL(url);
}

// ---------------------------------------------------------------------------
// Sismógrafo
// ---------------------------------------------------------------------------

export function fetchSeismograph(token: string) {
  return apiRequest<SeismographState>('/api/seismograph', { token });
}

/** Arma (o re-arma con una llave nueva) el canario personal. */
export async function armPersonalCanary(token: string, secrets: UnlockedVaultSecrets, account: Account, state: SeismographState) {
  const used = state.personal.map((c) => c.derivationIndex ?? -1);
  const derivationIndex = used.length ? Math.max(...used) + 1 : 0;
  const address = deriveCanaryTaprootAddress(secrets.mnemonic, derivationIndex);
  const auth = signAction(secrets.mlDsaSecretKeyB64, account.alias, 'arm_canary', { address, derivationIndex });
  return apiRequest<{ id: string; address: string }>('/api/seismograph/canary/arm', {
    method: 'POST',
    token,
    body: { address, derivationIndex, ...auth },
  });
}

/**
 * Firma ahora el barrido de todos los UTXOs expuestos hacia una dirección nueva de la bóveda.
 * El Guardián lo guarda y lo emite solo si el sismógrafo dispara la política. Usa un fee alto
 * porque se emitiría en plena alarma.
 */
export async function presignExposedSweep(params: {
  token: string;
  secrets: UnlockedVaultSecrets;
  account: Account;
  exposed: UtxoRecord[];
  feeRate: number;
}) {
  const { token, secrets, account, exposed } = params;
  if (exposed.length === 0) throw new Error('No hay UTXOs expuestos para cubrir.');
  if (exposed.some((u) => u.scriptType !== 'p2tr_exposed')) throw new Error('Solo se presignan UTXOs Taproot expuestos.');
  const feeRate = Math.min(500, Math.max(2, Math.ceil(params.feeRate * 3)));
  const totalIn = exposed.reduce((s, u) => s + u.amountSats, 0);
  const fee = estimateFee(exposed, 1, feeRate);
  if (totalIn - fee < DUST_SATS) throw new Error('Los UTXOs expuestos no alcanzan a cubrir el fee del barrido.');
  const built = buildAndSignSpend({
    mnemonic: secrets.mnemonic,
    inputs: await toSpecs(token, exposed),
    outputs: [{ address: await reserveAddress(token, account.alias), amountSats: totalIn - fee }],
    path: 'guardian',
  });
  const tx = parseTx(built.unsignedTxHex);
  built.inputWitnesses.forEach((w, i) => {
    if (w.kind !== 'p2tr') throw new Error('Entrada inesperada en el barrido.');
    tx.updateInput(i, { finalScriptWitness: [fromHex(w.sigHex)] });
  });
  const auth = signAction(secrets.mlDsaSecretKeyB64, account.alias, 'presign_sweep', { txid: built.txid });
  return apiRequest<{ id: string; txid: string; inputCount: number; feeSats: number; broadcastNow: boolean }>('/api/seismograph/presign-sweep', {
    method: 'POST',
    token,
    body: { txHex: tx.hex, ...auth },
  });
}

export async function setAutoPolicy(
  token: string,
  secrets: UnlockedVaultSecrets,
  account: Account,
  policy: { threshold: 1 | 2 | 3; targetMode: 'WARNING' | 'QUANTUM_ALERT' } | null
) {
  const auth = policy
    ? signAction(secrets.mlDsaSecretKeyB64, account.alias, 'set_auto_policy', policy)
    : signAction(secrets.mlDsaSecretKeyB64, account.alias, 'clear_auto_policy');
  return apiRequest<{ policy: unknown; responses: unknown[] }>('/api/seismograph/policy', {
    method: 'POST',
    token,
    body: policy ? { ...policy, ...auth } : { threshold: null, ...auth },
  });
}

export function simulateCanaryTrip(token: string, canaryId: string) {
  return apiRequest<{
    level: number;
    triggeredAccounts: number;
    myResponse: { modeBefore: string; modeAfter: string; sweepTxid: string | null } | null;
  }>('/api/seismograph/simulate-trip', { method: 'POST', token, body: { canaryId } });
}

export function rearmLadderCanary(token: string, canaryId: string) {
  return apiRequest<{ globalLevel: number }>('/api/seismograph/rearm', { method: 'POST', token, body: { canaryId } });
}

export type { VaultTier };
