/** Canal postcuántico app ↔ Guardián: el servidor obliga a usarlo y resiste suplantación, alteración y replay. */
import { after, before, describe, test } from 'node:test';
import assert from 'node:assert/strict';
import { apiRequest, configureApi } from '../src/lib/api.ts';
import { generateServerIdentity, identityFingerprint } from '../src/lib/pqChannel.ts';
import { makeUser, pay, realFetch, Server, startServer } from './helpers.ts';

describe('canal postcuántico obligatorio', () => {
  let s: Server;
  const identity = generateServerIdentity();

  before(async () => {
    s = await startServer({ PQ_CHANNEL_REQUIRED: '1', SERVER_PQ_KEM_SECRET_B64: identity.secretKeyB64 });
    globalThis.fetch = realFetch;
    configureApi({ baseUrl: s.base, serverKemPublicKeyB64: identity.publicKeyB64 });
  });
  after(() => {
    s.proc.kill();
    globalThis.fetch = realFetch;
    configureApi({ baseUrl: '', serverKemPublicKeyB64: null });
  });

  test('sin canal, la API rechaza toda llamada directa', async () => {
    for (const p of ['/api/market/rates', '/api/me', '/api/auth/challenge']) {
      const r = await realFetch(`${s.base}${p}`, { method: p.includes('auth') ? 'POST' : 'GET' });
      assert.equal(r.status, 426, p);
    }
    const id = await (await realFetch(`${s.base}/api/pq/identity`)).json();
    assert.equal(id.fingerprint, identityFingerprint(identity.publicKeyB64));
  });

  test('flujo completo por el canal: registro, pago y gasto del receptor', async () => {
    const a = await makeUser('canalA');
    const b = await makeUser('canalB');
    const r = await pay(a, b.alias, 70_000);
    assert.equal(r.sentSats, 70_000);
    const wb = await b.me();
    const received = wb.utxos.find((u) => u.amountSats === 70_000 && u.status === 'virgin')!;
    assert.equal((await pay(b, a.alias, 20_000, [received])).sentSats, 20_000);
  });

  test('servidor suplantado (llave distinta a la fijada): la app corta antes de mandar nada', async () => {
    const impostor = generateServerIdentity();
    configureApi({ baseUrl: s.base, serverKemPublicKeyB64: impostor.publicKeyB64 });
    try {
      // El servidor real no tiene la llave del impostor fijada en la app (y viceversa): el
      // apretón de manos no puede confirmarse, igual que si un MITM con certificado TLS falso respondiera.
      await assert.rejects(apiRequest('/api/market/rates'), /identidad postcuántica/);
    } finally {
      configureApi({ baseUrl: s.base, serverKemPublicKeyB64: identity.publicKeyB64 });
    }
  });

  test('respuesta alterada en tránsito: se descarta', async () => {
    await apiRequest('/api/market/rates'); // abre el canal
    globalThis.fetch = (async (input: string | URL | Request, init?: RequestInit) => {
      const res = await realFetch(input, init);
      if (!String(input).endsWith('/api/pq/call')) return res;
      const body = await res.json();
      const ct = Buffer.from(body.ct, 'base64');
      ct[5] ^= 0x01;
      return new Response(JSON.stringify({ ...body, ct: ct.toString('base64') }), { status: 200 });
    }) as typeof fetch;
    try {
      await assert.rejects(apiRequest('/api/market/rates'), /alterada/);
    } finally {
      globalThis.fetch = realFetch;
    }
  });

  test('respuesta sin sellar (p. ej. inyectada por un MITM): se descarta', async () => {
    globalThis.fetch = (async (input: string | URL | Request, init?: RequestInit) => {
      if (String(input).endsWith('/api/pq/call')) {
        return new Response(JSON.stringify({ btcUsd: 1, feeRateSatVb: 1 }), { status: 200 });
      }
      return realFetch(input, init);
    }) as typeof fetch;
    try {
      await assert.rejects(apiRequest('/api/market/rates'), /no autenticada/);
    } finally {
      globalThis.fetch = realFetch;
    }
  });

  test('llamada capturada y reenviada (replay): rechazada', async () => {
    let captured: string | null = null;
    globalThis.fetch = (async (input: string | URL | Request, init?: RequestInit) => {
      if (String(input).endsWith('/api/pq/call')) captured = String(init?.body);
      return realFetch(input, init);
    }) as typeof fetch;
    try {
      await apiRequest('/api/market/rates');
    } finally {
      globalThis.fetch = realFetch;
    }
    assert.ok(captured);
    const replay = await realFetch(`${s.base}/api/pq/call`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: captured! });
    assert.equal(replay.status, 400);
    assert.match((await replay.json()).error, /repetida/);
  });

  test('canal desconocido (servidor reiniciado o canal vencido): la app reabre el canal sola', async () => {
    await apiRequest('/api/market/rates'); // canal abierto
    let handshakes = 0;
    let forged = false;
    globalThis.fetch = (async (input: string | URL | Request, init?: RequestInit) => {
      const url = String(input);
      if (url.endsWith('/api/pq/handshake')) handshakes++;
      if (url.endsWith('/api/pq/call') && !forged) {
        // El servidor ya no conoce este canal (como tras un reinicio).
        forged = true;
        const body = JSON.parse(String(init?.body));
        return realFetch(input, { ...init, body: JSON.stringify({ ...body, channelId: 'f'.repeat(32) }) });
      }
      return realFetch(input, init);
    }) as typeof fetch;
    try {
      const rates = await apiRequest<{ btcUsd: number }>('/api/market/rates');
      assert.ok(rates.btcUsd > 0);
      assert.equal(handshakes, 1, 'exactamente un apretón de manos nuevo');
    } finally {
      globalThis.fetch = realFetch;
    }
  });
});
