/**
 * Tests de integración: levantan el servidor real con una base temporal y ejercitan la API
 * con el mismo código de cliente que usa el navegador (src/lib/vaultClient.ts).
 */
import { after, before, describe, test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { deriveAuthKeyHex, encapsulateMemo, signAction, signCanonicalPayload } from '../src/lib/pqCrypto.ts';
import { buildAndSignSpend, deriveUserSlotMaterial, toHex } from '../src/lib/pqVault.ts';
import { recoverWithoutGuardian, reserveAddress, spendWithGuardian } from '../src/lib/vaultClient.ts';
import type { CryptoWorkspace } from '../src/types/wallet.ts';
import { api, hidden, makeUser, pay, realFetch, Server, START_SATS, startServer, useServer } from './helpers.ts';

describe('servidor (bloque de 10 min)', () => {
  let s: Server;
  before(async () => {
    s = await startServer();
    useServer(s);
  });
  after(() => {
    s.proc.kill();
    globalThis.fetch = realFetch;
  });

  test('el desafío no entrega la bóveda cifrada; el desbloqueo exige la contraseña y bloquea por intentos', async () => {
    const u = await makeUser('ana');
    const ch = await api('/api/auth/challenge', { alias: u.alias });
    assert.equal(ch.status, 200);
    assert.equal(ch.data.encryptedVaultBlob, undefined);
    const ghost = await api('/api/auth/challenge', { alias: 'nadie.qpay.ar' });
    assert.equal(ghost.status, 200, 'no revela si el alias existe');

    for (let i = 0; i < 5; i++) {
      const bad = await api('/api/auth/unlock', { alias: u.alias, authKeyHex: '00'.repeat(32) });
      assert.equal(bad.status, 401);
    }
    const locked = await api('/api/auth/unlock', {
      alias: u.alias,
      authKeyHex: await deriveAuthKeyHex(u.password, ch.data.authSaltB64, ch.data.authIter),
    });
    assert.equal(locked.status, 429, 'bloqueo tras 5 fallos');
  });

  test('login completo: desafío → desbloqueo → firma ML-DSA', async () => {
    const u = await makeUser('login');
    const ch = await api('/api/auth/challenge', { alias: u.alias });
    const authKeyHex = await deriveAuthKeyHex(u.password, ch.data.authSaltB64, ch.data.authIter);
    const unlocked = await api('/api/auth/unlock', { alias: u.alias, authKeyHex });
    assert.equal(unlocked.status, 200);
    assert.ok(unlocked.data.encryptedVaultBlob);
    const sig = signCanonicalPayload({ action: 'login', alias: u.alias, nonce: ch.data.nonce }, u.secrets.mlDsaSecretKeyB64);
    const login = await api('/api/auth/login', { alias: u.alias, nonce: ch.data.nonce, signature: sig });
    assert.equal(login.status, 200);
    const replay = await api('/api/auth/login', { alias: u.alias, nonce: ch.data.nonce, signature: sig });
    assert.equal(replay.status, 401, 'el desafío es de un solo uso');
  });

  test('el servidor nunca guarda llaves públicas ni secretos de UTXOs sin gastar', async () => {
    const u = await makeUser('priv');
    const w = await u.me();
    const db = fs.readFileSync(path.join(s.dataDir, 'qpay-v4.sqlite'));
    const wal = fs.existsSync(path.join(s.dataDir, 'qpay-v4.sqlite-wal')) ? fs.readFileSync(path.join(s.dataDir, 'qpay-v4.sqlite-wal')) : Buffer.alloc(0);
    const haystack = Buffer.concat([db, wal]);
    for (let slot = 0; slot < w.account.nextSlot; slot++) {
      const m = deriveUserSlotMaterial(u.secrets.mnemonic, slot, 5);
      for (const pk of [...m.pubkeys, m.userSecret, m.userHash]) {
        assert.equal(haystack.includes(Buffer.from(pk)), false, `slot ${slot}: aparece en binario`);
        assert.equal(haystack.includes(Buffer.from(toHex(pk))), false, `slot ${slot}: aparece en hex`);
      }
    }
  });

  test('pago entre usuarios y el receptor puede gastar lo recibido', async () => {
    const a = await makeUser('alice');
    const b = await makeUser('bob');
    const r = await pay(a, b.alias, 120_000);
    assert.equal(r.sentSats, 120_000);
    const wb = await b.me();
    assert.equal(wb.account.btcSats, START_SATS + 120_000);
    const received = hidden(wb).find((u) => u.amountSats === 120_000)!;
    const back = await pay(b, a.alias, 50_000, [received]);
    assert.equal(back.sentSats, 50_000);
  });

  test('no se puede crear saldo: salidas mayores que entradas son rechazadas', async () => {
    const u = await makeUser('mint');
    const w = await u.me();
    const inputs = hidden(w);
    const dest = await reserveAddress(u.token, u.alias);
    const { guardianHashHex } = (await api('/api/vault/guardian-hashes?from=' + inputs[0].derivationIndex + '&count=1', undefined, u.token)).data.hashes[0];
    const built = buildAndSignSpend({
      mnemonic: u.secrets.mnemonic,
      inputs: [{ txid: inputs[0].txid, vout: inputs[0].vout, amountSats: inputs[0].amountSats, kind: 'vault', slot: inputs[0].derivationIndex, multisigN: 5, guardianHashHex }],
      outputs: [{ address: dest, amountSats: 10_000_000 }],
      path: 'guardian',
    });
    const r = await api(
      '/api/btc/spend',
      {
        unsignedTxHex: built.unsignedTxHex,
        envelope: await encapsulateMemo(JSON.stringify({ inputs: built.inputWitnesses }), w.account.guardianMlKemPublicKey),
        ...signAction(u.secrets.mlDsaSecretKeyB64, u.alias, 'btc_spend', { txid: built.txid }),
      },
      u.token
    );
    assert.equal(r.status, 400);
    assert.equal((await u.me()).account.btcSats, START_SATS);
  });

  test('encabezados de seguridad: CSP estricta, sin embebido, API sin caché', async () => {
    const res = await fetch(`${s.base}/api/market/rates`);
    const csp = res.headers.get('content-security-policy') || '';
    assert.match(csp, /default-src 'none'/);
    assert.match(csp, /script-src 'self'(;|$)/, 'solo scripts del propio origen, sin inline ni eval');
    assert.match(csp, /connect-src 'self'/, 'la página no puede mandar datos a otros dominios');
    assert.match(csp, /frame-ancestors 'none'/);
    assert.doesNotMatch(csp, /unsafe-inline|unsafe-eval/);
    assert.equal(res.headers.get('x-content-type-options'), 'nosniff');
    assert.equal(res.headers.get('x-frame-options'), 'DENY');
    assert.equal(res.headers.get('referrer-policy'), 'no-referrer');
    assert.equal(res.headers.get('cache-control'), 'no-store');
    assert.equal(res.headers.get('x-powered-by'), null);
  });

  test('el endpoint de RBF ya no existe', async () => {
    const u = await makeUser('rbf');
    const r = await api('/api/watchtower/rbf-rescue', {}, u.token);
    assert.notEqual(r.status, 201);
  });

  test('una firma vieja no sirve para otra acción ni se puede reutilizar', async () => {
    const u = await makeUser('replay');
    const crisis = signAction(u.secrets.mlDsaSecretKeyB64, u.alias, 'set_security_mode', { securityMode: 'QUANTUM_ALERT' });
    assert.equal((await api('/api/security/mode', { securityMode: 'QUANTUM_ALERT', ...crisis }, u.token)).status, 200);
    // Reusar la misma firma
    assert.equal((await api('/api/security/mode', { securityMode: 'QUANTUM_ALERT', ...crisis }, u.token)).status, 409);
    // Usar una firma de otra acción para bajar la política
    const other = signAction(u.secrets.mlDsaSecretKeyB64, u.alias, 'rotate_receive');
    assert.equal((await api('/api/security/mode', { securityMode: 'NORMAL', ...other }, u.token)).status, 403);
    // Firma válida de "QUANTUM_ALERT" usada para pedir "NORMAL"
    const fresh = signAction(u.secrets.mlDsaSecretKeyB64, u.alias, 'set_security_mode', { securityMode: 'QUANTUM_ALERT' });
    assert.equal((await api('/api/security/mode', { securityMode: 'NORMAL', ...fresh }, u.token)).status, 403);
    assert.equal((await u.me()).account.securityMode, 'QUANTUM_ALERT');

    // Transferencia: la firma cubre activo, monto y destinatario
    const t = signAction(u.secrets.mlDsaSecretKeyB64, u.alias, 'transfer', { asset: 'LN', amount: 100, recipientAlias: 'sofia.qpay.ar', kind: 'lightning_pay' });
    assert.equal((await api('/api/transfers', { recipientAlias: 'sofia.qpay.ar', asset: 'LN', amount: 100, kind: 'lightning_pay', ...t }, u.token)).status, 201);
    assert.equal((await api('/api/transfers', { recipientAlias: 'lucas.qpay.ar', asset: 'USDC', amount: 100, kind: 'usdc_send', ...t }, u.token)).status, 403);
  });

  test('varios UTXOs en distintas direcciones: siempre funciona (orden de entradas)', async () => {
    for (let i = 0; i < 4; i++) {
      const u = await makeUser('multi');
      await api('/api/faucet/receive', {}, u.token);
      await api('/api/faucet/receive', {}, u.token);
      const w = await u.me();
      const r = await pay(u, 'sofia.qpay.ar', 600_000, hidden(w));
      assert.equal(r.sentSats, 600_000);
    }
  });

  test('anti-consolidación: rechaza juntar direcciones si una sola alcanza', async () => {
    const u = await makeUser('consol');
    await api('/api/faucet/receive', {}, u.token);
    const w = await u.me();
    await assert.rejects(pay(u, 'sofia.qpay.ar', 50_000, hidden(w)), /Anti-consolidación/);
  });

  test('doble gasto concurrente: solo una transacción pasa', async () => {
    const u = await makeUser('race');
    const v = await makeUser('dest');
    const w = await u.me();
    const dest = await reserveAddress(u.token, v.alias);
    const inputs = hidden(w);
    const { guardianHashHex } = (await api(`/api/vault/guardian-hashes?from=${inputs[0].derivationIndex}&count=1`, undefined, u.token)).data.hashes[0];
    const change = await reserveAddress(u.token, u.alias);
    const built = buildAndSignSpend({
      mnemonic: u.secrets.mnemonic,
      inputs: [{ txid: inputs[0].txid, vout: inputs[0].vout, amountSats: 400_000, kind: 'vault', slot: inputs[0].derivationIndex, multisigN: 5, guardianHashHex }],
      outputs: [{ address: dest, amountSats: 300_000 }, { address: change, amountSats: 95_000 }],
      path: 'guardian',
    });
    const envelope = await encapsulateMemo(JSON.stringify({ inputs: built.inputWitnesses }), w.account.guardianMlKemPublicKey);
    const results = await Promise.all(
      Array.from({ length: 6 }, () =>
        api('/api/btc/spend', { unsignedTxHex: built.unsignedTxHex, envelope, ...signAction(u.secrets.mlDsaSecretKeyB64, u.alias, 'btc_spend', { txid: built.txid }) }, u.token)
      )
    );
    assert.equal(results.filter((r) => r.status === 201).length, 1, JSON.stringify(results.map((r) => r.status)));
    assert.equal((await v.me()).account.btcSats, START_SATS + 300_000);
  });

  test('modo Crisis congela UTXOs ocultos pero permite barrer expuestos; modo Alerta bloquea pagos a terceros', async () => {
    const u = await makeUser('modes');
    const setMode = async (mode: string) =>
      api('/api/security/mode', { securityMode: mode, ...signAction(u.secrets.mlDsaSecretKeyB64, u.alias, 'set_security_mode', { securityMode: mode }) }, u.token);
    await setMode('WARNING');
    await assert.rejects(pay(u, 'sofia.qpay.ar', 50_000), /WARNING/);
    await setMode('QUANTUM_ALERT');
    await assert.rejects(pay(u, u.alias, 50_000), /congelados/);
    const w = await u.me();
    const exposed = w.utxos.filter((x) => x.status === 'virgin' && x.pubkeyExposed);
    assert.equal(exposed.length, 1);
    const sweep = await spendWithGuardian({ token: u.token, secrets: u.secrets, account: w.account, inputs: exposed, destination: null, feeRate: 12 });
    assert.ok(sweep.feeSats > 0);
    assert.equal((await u.me()).utxos.filter((x) => x.status === 'virgin' && x.pubkeyExposed).length, 0);
  });

  test('UTXOs en la misma dirección se gastan juntos', async () => {
    const u = await makeUser('sameaddr');
    const v = await makeUser('payer');
    // Dos pagos a la misma dirección (simula un tercero que reutiliza la dirección)
    const addr = await reserveAddress(v.token, u.alias);
    for (const amount of [60_000, 70_000]) {
      const w = await v.me();
      await spendWithGuardian({
        token: v.token,
        secrets: v.secrets,
        account: w.account,
        inputs: hidden(w).slice(0, 1),
        destination: { address: addr, amountSats: amount },
        feeRate: 12,
      });
    }
    const wu = await u.me();
    const atAddr = hidden(wu).filter((x) => x.address === addr);
    assert.equal(atAddr.length, 2);
    await assert.rejects(pay(u, 'sofia.qpay.ar', 20_000, [atAddr[0]]), /misma dirección/);
    const ok = await pay(u, 'sofia.qpay.ar', 20_000, atAddr);
    assert.equal(ok.sentSats, 20_000);
  });

  test('rescate sin Guardián antes de tiempo: rechazado', async () => {
    const u = await makeUser('early');
    const w = await u.me();
    await assert.rejects(
      recoverWithoutGuardian({
        token: u.token,
        secrets: u.secrets,
        account: w.account,
        inputs: hidden(w),
        destinationAddress: w.account.btcReceiveAddress!,
        feeRate: 12,
        csvBlocks: w.chain.recoveryCsvBlocks,
      }),
      /antigüedad/
    );
  });
});

describe('servidor (bloques acelerados para probar el rescate CSV)', () => {
  let s: Server;
  before(async () => {
    s = await startServer({ SIM_SECONDS_PER_BLOCK: '0.0002' });
    useServer(s);
  });
  after(() => {
    s.proc.kill();
    globalThis.fetch = realFetch;
  });

  test('rescate sin Guardián después de la espera CSV', async () => {
    const u = await makeUser('rescue');
    let w = await u.me();
    const waitMs = w.chain.recoveryCsvBlocks * w.chain.simSecondsPerBlock * 1000 + 500;
    await new Promise((r) => setTimeout(r, waitMs));
    w = await u.me();
    const inputs = hidden(w);
    assert.ok(inputs[0].ageBlocks >= w.chain.recoveryCsvBlocks);
    const r = await recoverWithoutGuardian({
      token: u.token,
      secrets: u.secrets,
      account: w.account,
      inputs,
      destinationAddress: 'bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4',
      feeRate: 12,
      csvBlocks: w.chain.recoveryCsvBlocks,
    });
    assert.ok(r.txid);
    const after = await u.me();
    assert.equal(hidden(after).length, 0);
    assert.equal(after.ledger[0].txType, 'vault_recovery');
  });
});
