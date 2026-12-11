import { test } from 'node:test';
import assert from 'node:assert/strict';
import { HDKey } from '@scure/bip32';
import { mnemonicToSeedSync } from '@scure/bip39';
import { p2tr } from '@scure/btc-signer/payment.js';
import { pubSchnorr } from '@scure/btc-signer/utils.js';
import * as V from '../src/lib/pqVault.ts';
import { createBip39Mnemonic } from '../src/lib/btcHd.ts';

const seed = '11'.repeat(32);
const ACC = 'acc-test';

function vaultInput(m: string, slot: number, n: V.VaultTier, amountSats = 500_000): V.SpendInputSpec {
  return {
    txid: 'aa'.repeat(32),
    vout: slot,
    amountSats,
    kind: 'vault',
    slot,
    multisigN: n,
    guardianHashHex: V.guardianHashFor(seed, ACC, slot),
  };
}

function finalizeGuardian(built: V.BuiltSpend, slots: number[], guardianSecret?: Uint8Array) {
  const tx = V.parseTx(built.unsignedTxHex);
  built.inputWitnesses.forEach((w, i) => {
    if (w.kind === 'vault') {
      tx.updateInput(i, {
        finalScriptWitness: V.guardianPathWitness(
          w.sigsHex.map(V.fromHex),
          V.fromHex(w.userSecretHex),
          guardianSecret ?? V.guardianSecretFor(seed, ACC, slots[i]),
          V.fromHex(w.witnessScriptHex)
        ),
      });
    } else {
      tx.updateInput(i, { finalScriptWitness: [V.fromHex(w.sigHex)] });
    }
  });
  return tx;
}

for (const n of [5, 10, 20] as const) {
  test(`bóveda ${n} llaves: rama Guardián válida y estimación de tamaño cercana`, () => {
    const m = createBip39Mnemonic();
    const addr = V.deriveVaultAddress(m, 3, n, V.guardianHashFor(seed, ACC, 3));
    const out = V.deriveVaultAddress(m, 4, n, V.guardianHashFor(seed, ACC, 4));
    const built = V.buildAndSignSpend({
      mnemonic: m,
      inputs: [vaultInput(m, 3, n)],
      outputs: [{ address: out.address, amountSats: 490_000 }],
      path: 'guardian',
    });
    const tx = finalizeGuardian(built, [3]);
    const r = V.verifyTransaction(tx, [{ address: addr.address, amountSats: 500_000, kind: 'vault' }]);
    assert.equal(r.feeSats, 10_000);
    assert.equal(r.inputs[0].path, 'guardian');
    assert.equal(r.inputs[0].sigsVerified, n);
    assert.ok(Math.abs(r.vsize - built.vbytes) <= 8, `vsize ${r.vsize} vs estimado ${built.vbytes}`);
  });
}

test('rechaza secreto del Guardián incorrecto', () => {
  const m = createBip39Mnemonic();
  const addr = V.deriveVaultAddress(m, 0, 5, V.guardianHashFor(seed, ACC, 0));
  const built = V.buildAndSignSpend({
    mnemonic: m,
    inputs: [vaultInput(m, 0, 5)],
    outputs: [{ address: addr.address, amountSats: 490_000 }],
    path: 'guardian',
  });
  const tx = finalizeGuardian(built, [0], new Uint8Array(32).fill(7));
  assert.throws(() => V.verifyTransaction(tx, [{ address: addr.address, amountSats: 500_000, kind: 'vault' }]), /Guardián/);
});

test('rechaza secreto del usuario incorrecto y firmas sobre otra transacción', () => {
  const m = createBip39Mnemonic();
  const addr = V.deriveVaultAddress(m, 0, 5, V.guardianHashFor(seed, ACC, 0));
  const prev = [{ address: addr.address, amountSats: 500_000, kind: 'vault' as const }];
  const mk = (amount: number) =>
    V.buildAndSignSpend({
      mnemonic: m,
      inputs: [vaultInput(m, 0, 5)],
      outputs: [{ address: addr.address, amountSats: amount }],
      path: 'guardian',
    });
  const a = mk(490_000);
  const w = a.inputWitnesses[0] as Extract<V.InputWitnessPayload, { kind: 'vault' }>;
  const badUser = V.parseTx(a.unsignedTxHex);
  badUser.updateInput(0, {
    finalScriptWitness: V.guardianPathWitness(w.sigsHex.map(V.fromHex), new Uint8Array(32), V.guardianSecretFor(seed, ACC, 0), V.fromHex(w.witnessScriptHex)),
  });
  assert.throws(() => V.verifyTransaction(badUser, prev), /usuario/);

  // Firmas de la tx A pegadas en la tx B (otro monto): deben fallar.
  const b = mk(480_000);
  const swapped = V.parseTx(b.unsignedTxHex);
  swapped.updateInput(0, {
    finalScriptWitness: V.guardianPathWitness(w.sigsHex.map(V.fromHex), V.fromHex(w.userSecretHex), V.guardianSecretFor(seed, ACC, 0), V.fromHex(w.witnessScriptHex)),
  });
  assert.throws(() => V.verifyTransaction(swapped, prev), /ECDSA/);
});

test('rama de rescate: exige antigüedad CSV y nSequence correcto', () => {
  const m = createBip39Mnemonic();
  const addr = V.deriveVaultAddress(m, 2, 5, V.guardianHashFor(seed, ACC, 2));
  const built = V.buildAndSignSpend({
    mnemonic: m,
    inputs: [vaultInput(m, 2, 5)],
    outputs: [{ address: addr.address, amountSats: 495_000 }],
    path: 'recovery',
  });
  const tx = V.parseTx(built.fullTxHex!);
  const prev = { address: addr.address, amountSats: 500_000, kind: 'vault' as const };
  assert.throws(() => V.verifyTransaction(tx, [{ ...prev, ageBlocks: V.RECOVERY_CSV_BLOCKS - 1 }]), /antigüedad/);
  const ok = V.verifyTransaction(tx, [{ ...prev, ageBlocks: V.RECOVERY_CSV_BLOCKS }]);
  assert.equal(ok.inputs[0].path, 'recovery');

  // Misma tx armada para la rama Guardián (nSequence final) no puede usar el rescate.
  const g = V.buildAndSignSpend({
    mnemonic: m,
    inputs: [vaultInput(m, 2, 5)],
    outputs: [{ address: addr.address, amountSats: 495_000 }],
    path: 'guardian',
  });
  const w = g.inputWitnesses[0] as Extract<V.InputWitnessPayload, { kind: 'vault' }>;
  const t2 = V.parseTx(g.unsignedTxHex);
  t2.updateInput(0, { finalScriptWitness: V.recoveryPathWitness(w.sigsHex.map(V.fromHex), V.fromHex(w.userSecretHex), V.fromHex(w.witnessScriptHex)) });
  assert.throws(() => V.verifyTransaction(t2, [{ ...prev, ageBlocks: 99_999 }]), /nSequence/);
});

test('parser estricto: rechaza scripts que no son la plantilla', () => {
  const m = createBip39Mnemonic();
  const a = V.deriveVaultAddress(m, 0, 5, V.guardianHashFor(seed, ACC, 0));
  const tampered = new Uint8Array(a.witnessScript);
  tampered[0] = 0x64; // OP_NOTIF en lugar de OP_IF
  assert.throws(() => V.parseVaultWitnessScript(tampered), /plantilla/);
  assert.doesNotThrow(() => V.parseVaultWitnessScript(a.witnessScript));
});

test('derivación hardened: cada slot tiene llaves y secretos independientes', () => {
  const m = createBip39Mnemonic();
  const s0 = V.deriveUserSlotMaterial(m, 0, 5);
  const s1 = V.deriveUserSlotMaterial(m, 1, 5);
  assert.notDeepEqual(s0.userSecret, s1.userSecret);
  const all = new Set([...s0.pubkeys, ...s1.pubkeys].map(V.toHex));
  assert.equal(all.size, 10);
});

test('Taproot expuesto + bóveda en la misma transacción', () => {
  const m = createBip39Mnemonic();
  const tAddr = p2tr(pubSchnorr(HDKey.fromMasterSeed(mnemonicToSeedSync(m)).derive("m/86'/0'/0'/0/900").privateKey!)).address;
  const vAddr = V.deriveVaultAddress(m, 0, 5, V.guardianHashFor(seed, ACC, 0));
  const built = V.buildAndSignSpend({
    mnemonic: m,
    inputs: [vaultInput(m, 0, 5, 100_000), { txid: 'bb'.repeat(32), vout: 0, amountSats: 50_000, kind: 'p2tr', slot: 900, multisigN: 1 }],
    outputs: [{ address: vAddr.address, amountSats: 140_000 }],
    path: 'guardian',
  });
  const tx = finalizeGuardian(built, [0, 0]);
  const r = V.verifyTransaction(tx, [
    { address: vAddr.address, amountSats: 100_000, kind: 'vault' },
    { address: tAddr, amountSats: 50_000, kind: 'p2tr' },
  ]);
  assert.deepEqual(r.inputs.map((i) => i.path), ['guardian', 'taproot_key']);
});
