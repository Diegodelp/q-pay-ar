/** Tests de integración del sismógrafo (fase 2). Servidor propio: los disparos globales no afectan otras suites. */
import { after, before, describe, test } from 'node:test';
import assert from 'node:assert/strict';
import { deriveCanaryTaprootAddress } from '../src/lib/btcHd.ts';
import { signAction } from '../src/lib/pqCrypto.ts';
import {
  armPersonalCanary,
  fetchSeismograph,
  presignExposedSweep,
  reserveAddress,
  setAutoPolicy,
  simulateCanaryTrip,
  spendWithGuardian,
} from '../src/lib/vaultClient.ts';
import { api, makeUser, realFetch, Server, START_SATS, startServer, useServer, User } from './helpers.ts';

const exposedOf = async (u: User) => (await u.me()).utxos.filter((x) => x.status === 'virgin' && x.scriptType === 'p2tr_exposed');

async function setMode(u: User, mode: string) {
  const auth = signAction(u.secrets.mlDsaSecretKeyB64, u.alias, 'set_security_mode', { securityMode: mode });
  const r = await api('/api/security/mode', { securityMode: mode, ...auth }, u.token);
  assert.equal(r.status, 200);
}

async function policy(u: User, threshold: 1 | 2 | 3 | null, targetMode: 'WARNING' | 'QUANTUM_ALERT' = 'QUANTUM_ALERT') {
  const w = await u.me();
  return setAutoPolicy(u.token, u.secrets, w.account, threshold === null ? null : { threshold, targetMode });
}

async function presign(u: User) {
  const w = await u.me();
  return presignExposedSweep({ token: u.token, secrets: u.secrets, account: w.account, exposed: await exposedOf(u), feeRate: 12 });
}

async function arm(u: User) {
  const w = await u.me();
  return armPersonalCanary(u.token, u.secrets, w.account, await fetchSeismograph(u.token));
}

describe('sismógrafo', () => {
  let s: Server;
  before(async () => {
    s = await startServer();
    useServer(s);
  });
  after(() => {
    s.proc.kill();
    globalThis.fetch = realFetch;
  });

  test('escalera sembrada al arrancar y nivel inicial en calma', async () => {
    const u = await makeUser('calma');
    const st = await fetchSeismograph(u.token);
    assert.deepEqual(st.ladder.map((c) => c.rungBits), [136, 152, 168, 184, 200, 256]);
    assert.ok(st.ladder.every((c) => c.status === 'armed' && c.address.startsWith('bc1p')));
    assert.equal(st.level, 0);
    assert.equal(st.policy, null);
    assert.equal(st.exposedUncovered, 1, 'el Taproot de bienvenida está expuesto y sin cubrir');
  });

  test('canario personal: índice nuevo obligatorio, disparo sin política solo avisa, re-armar limpia', async () => {
    const u = await makeUser('canario');
    await arm(u);
    // Reusar el índice 0 → rechazado
    const address = deriveCanaryTaprootAddress(u.secrets.mnemonic, 0);
    const reuse = await api(
      '/api/seismograph/canary/arm',
      { address, derivationIndex: 0, ...signAction(u.secrets.mlDsaSecretKeyB64, u.alias, 'arm_canary', { address, derivationIndex: 0 }) },
      u.token
    );
    assert.equal(reuse.status, 400);

    const st = await fetchSeismograph(u.token);
    const r = await simulateCanaryTrip(u.token, st.personal[0].id);
    assert.equal(r.level, 3);
    assert.equal(r.myResponse, null);
    const w = await u.me();
    assert.equal(w.account.securityMode, 'NORMAL', 'sin política firmada no se toca el modo');
    assert.equal(w.seismo.level, 3);
    assert.equal(w.seismo.personalTripped, true);

    await arm(u);
    const after = await fetchSeismograph(u.token);
    assert.equal(after.level, 0);
    assert.equal(after.personal.length, 1);
    assert.equal(after.personal[0].derivationIndex, 1);
  });

  test('no se puede disparar el canario de otra cuenta', async () => {
    const a = await makeUser('duenio');
    const b = await makeUser('intruso');
    await arm(a);
    const st = await fetchSeismograph(a.token);
    const r = await api('/api/seismograph/simulate-trip', { canaryId: st.personal[0].id }, b.token);
    assert.equal(r.status, 403);
  });

  test('respuesta completa: canario personal → modo Crisis + barrido presignado emitido', async () => {
    const u = await makeUser('respuesta');
    await policy(u, 3, 'QUANTUM_ALERT');
    const ps = await presign(u);
    assert.equal(ps.inputCount, 1);
    assert.equal((await fetchSeismograph(u.token)).exposedUncovered, 0);
    await arm(u);
    const st = await fetchSeismograph(u.token);
    const r = await simulateCanaryTrip(u.token, st.personal[0].id);
    assert.equal(r.myResponse?.modeAfter, 'QUANTUM_ALERT');
    assert.equal(r.myResponse?.sweepTxid, ps.txid);

    const w = await u.me();
    assert.equal(w.account.securityMode, 'QUANTUM_ALERT');
    assert.equal((await exposedOf(u)).length, 0);
    assert.equal(w.account.btcSats, START_SATS - ps.feeSats, 'los fondos quedan en la bóveda, menos el fee');
    const sweepEntry = w.ledger.find((l) => l.txType === 'seismic_sweep');
    assert.ok(sweepEntry);
    assert.equal(sweepEntry!.btcTxid, ps.txid);
    assert.equal((await fetchSeismograph(u.token)).sweep?.status, 'broadcast');
  });

  test('la política solo endurece: nunca relaja el modo', async () => {
    const u = await makeUser('endurece');
    await setMode(u, 'QUANTUM_ALERT');
    await policy(u, 3, 'WARNING');
    await arm(u);
    const st = await fetchSeismograph(u.token);
    await simulateCanaryTrip(u.token, st.personal[0].id);
    assert.equal((await u.me()).account.securityMode, 'QUANTUM_ALERT');
  });

  test('barrido presignado: solo expuestos, solo hacia la propia bóveda, sin replay', async () => {
    const u = await makeUser('presign');
    const other = await makeUser('ajeno');
    const w = await u.me();

    // Entrada oculta → rechazo
    const vaultUtxo = w.utxos.find((x) => x.scriptType === 'pq_vault' && x.status === 'virgin')!;
    await assert.rejects(
      presignExposedSweep({ token: u.token, secrets: u.secrets, account: w.account, exposed: [vaultUtxo], feeRate: 12 }),
      /Taproot expuestos/
    );

    // Salida a la bóveda de otra cuenta → rechazo del servidor
    const { buildAndSignSpend, parseTx, fromHex } = await import('../src/lib/pqVault.ts');
    const exp = (await exposedOf(u))[0];
    const foreign = await reserveAddress(u.token, other.alias);
    const built = buildAndSignSpend({
      mnemonic: u.secrets.mnemonic,
      inputs: [{ txid: exp.txid, vout: exp.vout, amountSats: exp.amountSats, kind: 'p2tr', slot: exp.derivationIndex, multisigN: 1 }],
      outputs: [{ address: foreign, amountSats: exp.amountSats - 2_000 }],
      path: 'guardian',
    });
    const tx = parseTx(built.unsignedTxHex);
    const wit = built.inputWitnesses[0];
    if (wit.kind !== 'p2tr') throw new Error('se esperaba p2tr');
    tx.updateInput(0, { finalScriptWitness: [fromHex(wit.sigHex)] });
    const auth = signAction(u.secrets.mlDsaSecretKeyB64, u.alias, 'presign_sweep', { txid: built.txid });
    const bad = await api('/api/seismograph/presign-sweep', { txHex: tx.hex, ...auth }, u.token);
    assert.equal(bad.status, 400);
    assert.match(bad.data.error, /propia bóveda/);
    // Misma autorización reutilizada → rechazada aunque cambie el cuerpo
    const replay = await api('/api/seismograph/presign-sweep', { txHex: tx.hex, ...auth }, u.token);
    assert.equal(replay.status, 409);
  });

  test('barrido vencido: si el usuario ya movió el UTXO, la alarma no emite nada', async () => {
    const u = await makeUser('vencido');
    await policy(u, 3);
    await presign(u);
    const w = await u.me();
    await spendWithGuardian({ token: u.token, secrets: u.secrets, account: w.account, inputs: await exposedOf(u), destination: null, feeRate: 12 });
    assert.equal((await fetchSeismograph(u.token)).sweep?.status, 'stale');
    await arm(u);
    const st = await fetchSeismograph(u.token);
    const r = await simulateCanaryTrip(u.token, st.personal[0].id);
    assert.equal(r.myResponse?.sweepTxid, null);
    assert.equal(r.myResponse?.modeAfter, 'QUANTUM_ALERT');
  });

  // Último: los disparos de la escalera son globales.
  test('escalera global: cada cuenta reacciona según su umbral; una política nueva actúa en el acto', async () => {
    const sensible = await makeUser('umbral2');
    const tolerante = await makeUser('umbral3');
    const tardio = await makeUser('tardio');
    await policy(sensible, 2, 'QUANTUM_ALERT');
    await policy(tolerante, 3, 'WARNING');

    const ladder = (await fetchSeismograph(sensible.token)).ladder;
    const rung = (bits: number) => ladder.find((c) => c.rungBits === bits)!;

    const r136 = await simulateCanaryTrip(sensible.token, rung(136).id);
    assert.equal(r136.level, 1);
    assert.equal((await sensible.me()).account.securityMode, 'NORMAL');

    await simulateCanaryTrip(sensible.token, rung(168).id);
    assert.equal((await sensible.me()).account.securityMode, 'QUANTUM_ALERT');
    assert.equal((await tolerante.me()).account.securityMode, 'NORMAL');

    await simulateCanaryTrip(tolerante.token, rung(200).id);
    assert.equal((await tolerante.me()).account.securityMode, 'WARNING');
    assert.equal((await fetchSeismograph(tardio.token)).level, 3);

    // Política firmada con la alarma ya activa → se aplica de inmediato
    assert.equal((await tardio.me()).account.securityMode, 'NORMAL');
    await policy(tardio, 2, 'WARNING');
    assert.equal((await tardio.me()).account.securityMode, 'WARNING');

    // Re-armar todo vuelve a calma (los modos no se relajan solos)
    for (const c of (await fetchSeismograph(tardio.token)).ladder.filter((x) => x.status === 'tripped')) {
      assert.equal((await api('/api/seismograph/rearm', { canaryId: c.id }, tardio.token)).status, 200);
    }
    const calm = await fetchSeismograph(tardio.token);
    assert.equal(calm.level, 0);
    assert.equal(calm.ladder.length, 6);
    assert.equal((await tardio.me()).account.securityMode, 'WARNING');
  });
});
