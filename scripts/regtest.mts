/**
 * Validación de la bóveda Q-Pay contra Bitcoin Core real en regtest.
 * Uso: npx tsx scripts/regtest.mts <rpcPort> <rpcUser> <rpcPass>
 * Cada caso compara el veredicto de bitcoind (testmempoolaccept / sendrawtransaction)
 * con el del verificador propio (verifyTransaction).
 */
import { HDKey } from '@scure/bip32';
import { mnemonicToSeedSync } from '@scure/bip39';
import { p2tr } from '@scure/btc-signer/payment.js';
import { pubSchnorr } from '@scure/btc-signer/utils.js';
import * as V from '../src/lib/pqVault.ts';
import { createBip39Mnemonic } from '../src/lib/btcHd.ts';

const [port, user, pass] = process.argv.slice(2);
V.setVaultNetwork('regtest');
const REGTEST = { bech32: 'bcrt', pubKeyHash: 0x6f, scriptHash: 0xc4, wif: 0xef };

let rpcId = 0;
async function rpc<T = any>(method: string, params: unknown[] = [], wallet?: string): Promise<T> {
  const res = await fetch(`http://127.0.0.1:${port}/${wallet ? `wallet/${wallet}` : ''}`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Authorization: 'Basic ' + Buffer.from(`${user}:${pass}`).toString('base64') },
    body: JSON.stringify({ jsonrpc: '1.0', id: ++rpcId, method, params }),
  });
  const j = (await res.json()) as { result: T; error: { message: string } | null };
  if (j.error) throw new Error(`${method}: ${j.error.message}`);
  return j.result;
}

const results: Array<{ name: string; ok: boolean; detail: string }> = [];
function record(name: string, ok: boolean, detail: string) {
  results.push({ name, ok, detail });
  console.log(`${ok ? 'OK  ' : 'FAIL'} ${name} — ${detail}`);
}

const seed = '22'.repeat(32);
const ACC = 'regtest-acc';
const m = createBip39Mnemonic();
let mineAddr = '';

async function mine(n: number) {
  // generatetoaddress acepta hasta ~ miles por llamada; partimos en lotes.
  while (n > 0) {
    const k = Math.min(n, 2000);
    await rpc('generatetoaddress', [k, mineAddr]);
    n -= k;
  }
}

async function fund(address: string, sats: number) {
  const txid = await rpc<string>('sendtoaddress', [address, sats / 1e8], 'w');
  await mine(1);
  const tx = await rpc<any>('getrawtransaction', [txid, true]);
  const vout = tx.vout.findIndex((o: any) => o.scriptPubKey.address === address);
  const height = (await rpc<any>('getblockchaininfo')).blocks;
  return { txid, vout, amountSats: sats, height };
}

async function accept(hex: string) {
  const [r] = await rpc<any[]>('testmempoolaccept', [[hex]]);
  return { allowed: Boolean(r.allowed), reason: r['reject-reason'] ?? '', vsize: r.vsize as number | undefined };
}

function ownVerifier(tx: ReturnType<typeof V.parseTx>, prevouts: V.Prevout[]) {
  try {
    V.verifyTransaction(tx, prevouts);
    return { allowed: true, reason: '' };
  } catch (e) {
    return { allowed: false, reason: (e as Error).message };
  }
}

function vaultSpec(slot: number, n: V.VaultTier, utxo: { txid: string; vout: number; amountSats: number }): V.SpendInputSpec {
  return { ...utxo, kind: 'vault', slot, multisigN: n, guardianHashHex: V.guardianHashFor(seed, ACC, slot) };
}

function finalize(built: V.BuiltSpend, slots: number[], opts: { guardianSecret?: Uint8Array; selector?: Uint8Array } = {}) {
  const tx = V.parseTx(built.unsignedTxHex);
  built.inputWitnesses.forEach((w, i) => {
    if (w.kind === 'vault') {
      const wit = V.guardianPathWitness(
        w.sigsHex.map(V.fromHex),
        V.fromHex(w.userSecretHex),
        opts.guardianSecret ?? V.guardianSecretFor(seed, ACC, slots[i]),
        V.fromHex(w.witnessScriptHex)
      );
      if (opts.selector) wit[wit.length - 2] = opts.selector;
      tx.updateInput(i, { finalScriptWitness: wit });
    } else {
      tx.updateInput(i, { finalScriptWitness: [V.fromHex(w.sigHex)] });
    }
  });
  return tx;
}

async function main() {
  await rpc('createwallet', ['w']);
  mineAddr = await rpc<string>('getnewaddress', [], 'w');
  await mine(101);
  const dest = await rpc<string>('getnewaddress', ['', 'bech32'], 'w');

  // 1) Rama Guardián con 5, 10 y 20 llaves; secretos incorrectos; selector no mínimo.
  for (const n of [5, 10, 20] as const) {
    const slot = n;
    const addr = V.deriveVaultAddress(m, slot, n, V.guardianHashFor(seed, ACC, slot));
    const u = await fund(addr.address, 1_000_000);
    const prev: V.Prevout[] = [{ address: addr.address, amountSats: u.amountSats, kind: 'vault' }];
    const mk = () =>
      V.buildAndSignSpend({ mnemonic: m, inputs: [vaultSpec(slot, n, u)], outputs: [{ address: dest, amountSats: 990_000 }], path: 'guardian' });

    const built = mk();
    const bad = finalize(built, [slot], { guardianSecret: new Uint8Array(32).fill(9) });
    const badCore = await accept(bad.hex);
    const badOwn = ownVerifier(bad, prev);
    record(`${n} llaves · secreto Guardián falso`, !badCore.allowed && !badOwn.allowed, `core: ${badCore.reason} · propio: ${badOwn.reason}`);

    const nonMinimal = finalize(built, [slot], { selector: new Uint8Array([2]) });
    const nmCore = await accept(nonMinimal.hex);
    const nmOwn = ownVerifier(nonMinimal, prev);
    record(`${n} llaves · selector OP_IF no mínimo`, !nmCore.allowed && !nmOwn.allowed, `core: ${nmCore.reason} · propio: ${nmOwn.reason}`);

    const good = finalize(built, [slot]);
    const goodCore = await accept(good.hex);
    const own = V.verifyTransaction(good, prev);
    record(
      `${n} llaves · rama Guardián válida`,
      goodCore.allowed && goodCore.vsize === own.vsize,
      `core vsize ${goodCore.vsize}, propio ${own.vsize}, estimado ${built.vbytes}${goodCore.reason ? ' · ' + goodCore.reason : ''}`
    );
    if (goodCore.allowed) {
      const txid = await rpc<string>('sendrawtransaction', [good.hex]);
      await mine(1);
      const conf = (await rpc<any>('getrawtransaction', [txid, true])).confirmations;
      record(`${n} llaves · minada`, conf >= 1, `${txid.slice(0, 16)}… confirmaciones ${conf}`);
    }
  }

  // 2) Taproot expuesto + bóveda en la misma transacción (barrido).
  {
    const priv = HDKey.fromMasterSeed(mnemonicToSeedSync(m)).derive("m/86'/0'/0'/0/900").privateKey!;
    const tAddr = p2tr(pubSchnorr(priv), undefined, REGTEST).address!;
    const vAddr = V.deriveVaultAddress(m, 40, 5, V.guardianHashFor(seed, ACC, 40));
    const out = V.deriveVaultAddress(m, 41, 5, V.guardianHashFor(seed, ACC, 41));
    const uv = await fund(vAddr.address, 300_000);
    const ut = await fund(tAddr, 200_000);
    const built = V.buildAndSignSpend({
      mnemonic: m,
      inputs: [vaultSpec(40, 5, uv), { ...ut, kind: 'p2tr', slot: 900, multisigN: 1 }],
      outputs: [{ address: out.address, amountSats: 490_000 }],
      path: 'guardian',
    });
    const tx = finalize(built, [40, 0]);
    const r = await accept(tx.hex);
    record('Barrido Taproot + bóveda', r.allowed, r.reason || `vsize ${r.vsize}`);
    if (r.allowed) {
      await rpc('sendrawtransaction', [tx.hex]);
      await mine(1);
    }
  }

  // 3) Rama de rescate: rechazada a 1 bloque del plazo, aceptada al cumplirlo.
  {
    const slot = 60;
    const addr = V.deriveVaultAddress(m, slot, 10, V.guardianHashFor(seed, ACC, slot));
    const u = await fund(addr.address, 500_000);
    const built = V.buildAndSignSpend({
      mnemonic: m,
      inputs: [vaultSpec(slot, 10, u)],
      outputs: [{ address: dest, amountSats: 490_000 }],
      path: 'recovery',
    });
    const hex = built.fullTxHex!;
    const early0 = await accept(hex);
    record('Rescate recién confirmado', !early0.allowed, `core: ${early0.reason}`);

    // El UTXO entró en el bloque u.height. Con BIP68 el gasto vale en un bloque de altura >= u.height + CSV.
    // testmempoolaccept evalúa contra el próximo bloque (tip + 1).
    console.log(`Minando ${V.RECOVERY_CSV_BLOCKS - 2} bloques…`);
    await mine(V.RECOVERY_CSV_BLOCKS - 2); // tip = h + CSV - 2 → próximo = h + CSV - 1
    const early = await accept(hex);
    const tx = V.parseTx(hex);
    const ownEarly = ownVerifier(tx, [{ address: addr.address, amountSats: u.amountSats, kind: 'vault', ageBlocks: V.RECOVERY_CSV_BLOCKS - 1 }]);
    record('Rescate a 1 bloque del plazo', !early.allowed && !ownEarly.allowed, `core: ${early.reason} · propio: ${ownEarly.reason}`);

    await mine(1); // próximo = h + CSV
    const onTime = await accept(hex);
    const ownOk = ownVerifier(tx, [{ address: addr.address, amountSats: u.amountSats, kind: 'vault', ageBlocks: V.RECOVERY_CSV_BLOCKS }]);
    record('Rescate al cumplir el plazo', onTime.allowed && ownOk.allowed, onTime.reason || `vsize ${onTime.vsize}`);
    if (onTime.allowed) {
      const txid = await rpc<string>('sendrawtransaction', [hex]);
      await mine(1);
      record('Rescate minado', (await rpc<any>('getrawtransaction', [txid, true])).confirmations >= 1, txid.slice(0, 16) + '…');
    }

    // La misma bóveda por la rama Guardián sigue funcionando en cualquier momento (otro UTXO).
  }

  const failed = results.filter((r) => !r.ok);
  console.log(`\n${results.length - failed.length}/${results.length} casos OK`);
  process.exit(failed.length ? 1 : 0);
}

main().catch((e) => {
  console.error(e);
  process.exit(2);
});
