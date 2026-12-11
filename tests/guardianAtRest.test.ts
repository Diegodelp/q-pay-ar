/** Secretos del Guardián cifrados en reposo: una copia de la base sola no alcanza. */
import { after, describe, test } from 'node:test';
import assert from 'node:assert/strict';
import path from 'node:path';
import Database from 'better-sqlite3';
import { expectStartupFailure, makeUser, pay, realFetch, Server, startServer, stopServer, useServer } from './helpers.ts';

const HEX64 = /^[0-9a-f]{64}$/i;

function openDb(s: Server) {
  return new Database(path.join(s.dataDir, 'qpay-v4.sqlite'));
}

describe('Guardián: cifrado en reposo', () => {
  let s: Server;
  after(async () => {
    if (s) await stopServer(s);
    globalThis.fetch = realFetch;
  });

  test('ciclo completo: cifrado, clave equivocada, sin clave, reinicio, filas cruzadas y migración', async () => {
    s = await startServer();
    useServer(s);
    const a = await makeUser('cifra');
    const b = await makeUser('cruce');
    const c = await makeUser('migra');
    await pay(a, b.alias, 30_000);

    // 1) En la base no hay secretos del Guardián ni del sistema en claro.
    await stopServer(s);
    {
      const db = openDb(s);
      const gks = db.prepare('SELECT * FROM guardian_keys').all() as Array<Record<string, string>>;
      assert.ok(gks.length >= 7, 'usuarios + cuentas del sistema');
      for (const g of gks) {
        assert.ok(g.guardian_seed_hex.startsWith('gk1:'), 'semilla cifrada');
        assert.ok(g.ml_kem_secret_key.startsWith('gk1:'), 'llave ML-KEM cifrada');
        assert.doesNotMatch(g.guardian_seed_hex, HEX64);
      }
      const sks = db.prepare('SELECT * FROM system_keys').all() as Array<Record<string, string>>;
      for (const k of sks) {
        for (const col of ['mnemonic', 'ml_dsa_secret_key', 'ml_kem_secret_key']) assert.ok(k[col].startsWith('gk1:'), `system_keys.${col}`);
      }
      db.close();
    }

    // 2) Clave equivocada → el servidor se niega a arrancar.
    const wrong = await expectStartupFailure({ GUARDIAN_MASTER_KEY: 'cd'.repeat(32) }, s.dataDir);
    assert.match(wrong, /no corresponde a esta base/);

    // 3) Producción sin clave → se niega a arrancar.
    const missing = await expectStartupFailure({ GUARDIAN_MASTER_KEY: '' }, s.dataDir);
    assert.match(missing, /obligatoria en producción/);

    // 4) Fila del Guardián de A copiada sobre B: no descifra (ligada a la cuenta). C: fila en claro para migrar.
    const bId = await (async () => {
      const db = openDb(s);
      const ids = Object.fromEntries(
        (db.prepare('SELECT id, alias FROM accounts WHERE alias IN (?, ?, ?)').all(a.alias, b.alias, c.alias) as Array<{ id: string; alias: string }>).map(
          (r) => [r.alias, r.id]
        )
      );
      const rowA = db.prepare('SELECT * FROM guardian_keys WHERE account_id = ?').get(ids[a.alias]) as Record<string, string>;
      db.prepare('UPDATE guardian_keys SET guardian_seed_hex = ? WHERE account_id = ?').run(rowA.guardian_seed_hex, ids[b.alias]);
      db.prepare('UPDATE guardian_keys SET guardian_seed_hex = ? WHERE account_id = ?').run('11'.repeat(32), ids[c.alias]);
      db.close();
      return ids[b.alias];
    })();

    // 5) Reinicio con la clave correcta: A sigue operando, B falla, C quedó migrado.
    s = await startServer({}, s.dataDir);
    useServer(s);
    const again = await pay(a, b.alias, 20_000);
    assert.equal(again.sentSats, 20_000);
    await assert.rejects(pay(b, a.alias, 10_000), /Error interno/, 'el Guardián de B no abre una fila ajena');
    {
      const db = openDb(s);
      const rows = db.prepare('SELECT account_id, guardian_seed_hex FROM guardian_keys').all() as Array<{ account_id: string; guardian_seed_hex: string }>;
      assert.ok(rows.every((r) => r.guardian_seed_hex.startsWith('gk1:')), 'la fila en claro se cifró al arrancar');
      assert.ok(rows.some((r) => r.account_id === bId));
      db.close();
    }
  });
});
