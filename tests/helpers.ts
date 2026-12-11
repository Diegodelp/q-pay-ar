/** Helpers compartidos por los tests de integración. */
import assert from 'node:assert/strict';
import { spawn, ChildProcess } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { createBip39Mnemonic, deriveDemoExposedTaprootAddress } from '../src/lib/btcHd.ts';
import { deriveAuthKeyHex, encryptVaultBlob, generateUserPQKeys, randomB64, sha256Hex, signAction } from '../src/lib/pqCrypto.ts';
import { fromHex } from '../src/lib/pqVault.ts';
import { apiRaw } from '../src/lib/api.ts';
import { reserveAddress, spendWithGuardian, topUpAddresses } from '../src/lib/vaultClient.ts';
import type { Account, CryptoWorkspace, UnlockedVaultSecrets, UtxoRecord } from '../src/types/wallet.ts';


// Saldo BTC inicial: 400k en la bóveda + 50k en el UTXO Taproot expuesto de demostración.
export const START_SATS = 450_000;
export const AUTH_ITER = 300_000; // mínimo aceptado por el servidor; más rápido para tests

export interface Server {
  base: string;
  dataDir: string;
  proc: ChildProcess;
}

export const TEST_GUARDIAN_KEY = 'ab'.repeat(32);

function serverEnv(dataDir: string, port: number, extraEnv: Record<string, string>) {
  return {
    ...process.env,
    NODE_ENV: 'production',
    SESSION_SECRET: 'test-secret',
    GUARDIAN_MASTER_KEY: TEST_GUARDIAN_KEY,
    DATA_DIR: dataDir,
    PORT: String(port),
    HOST: '127.0.0.1',
    AUTH_RATE_LIMIT: '1000',
    ...extraEnv,
  };
}

export async function startServer(extraEnv: Record<string, string> = {}, reuseDataDir?: string): Promise<Server> {
  const dataDir = reuseDataDir ?? fs.mkdtempSync(path.join(os.tmpdir(), 'qpay-test-'));
  const port = 40000 + Math.floor(Math.random() * 20000);
  const proc = spawn(process.execPath, ['--import', 'tsx', 'server.ts'], {
    env: serverEnv(dataDir, port, extraEnv),
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  let log = '';
  let exited = false;
  proc.stdout!.on('data', (d) => (log += d));
  proc.stderr!.on('data', (d) => (log += d));
  proc.on('exit', () => (exited = true));
  const base = `http://127.0.0.1:${port}`;
  for (let i = 0; i < 100 && !exited; i++) {
    try {
      await fetch(`${base}/api/market/rates`);
      return { base, dataDir, proc };
    } catch {
      await new Promise((r) => setTimeout(r, 200));
    }
  }
  proc.kill();
  throw new Error(`El servidor no arrancó:\n${log}`);
}

/** Arranca el servidor esperando que se niegue a iniciar; devuelve lo que imprimió. */
export function expectStartupFailure(extraEnv: Record<string, string>, dataDir: string): Promise<string> {
  return new Promise((resolve, reject) => {
    const proc = spawn(process.execPath, ['--import', 'tsx', 'server.ts'], {
      env: serverEnv(dataDir, 40000 + Math.floor(Math.random() * 20000), extraEnv),
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    let log = '';
    proc.stdout!.on('data', (d) => (log += d));
    proc.stderr!.on('data', (d) => (log += d));
    const timer = setTimeout(() => {
      proc.kill();
      reject(new Error(`El servidor arrancó cuando debía fallar:\n${log}`));
    }, 20_000);
    proc.on('exit', (code) => {
      clearTimeout(timer);
      if (code === 0) reject(new Error('Salió con código 0'));
      else resolve(log);
    });
  });
}

/** Espera a que el proceso termine (para reusar su carpeta de datos). */
export function stopServer(s: Server): Promise<void> {
  return new Promise((resolve) => {
    if (s.proc.exitCode !== null) return resolve();
    s.proc.once('exit', () => resolve());
    s.proc.kill();
  });
}

// El cliente del navegador usa rutas relativas: en Node las resolvemos contra el servidor de prueba.
export const realFetch = globalThis.fetch;
export function useServer(s: Server) {
  globalThis.fetch = ((input: string | URL | Request, init?: RequestInit) =>
    realFetch(typeof input === 'string' && input.startsWith('/') ? s.base + input : input, init)) as typeof fetch;
}

export async function api<T = any>(p: string, body?: unknown, token?: string): Promise<{ status: number; data: T }> {
  // Mismo cliente que la app: directo, o por el canal postcuántico si hay llave fijada (configureApi).
  return apiRaw(p, { method: body === undefined ? 'GET' : 'POST', token, body });
}

export interface User {
  alias: string;
  token: string;
  secrets: UnlockedVaultSecrets;
  password: string;
  me: () => Promise<CryptoWorkspace>;
}

let counter = 0;
export async function makeUser(name: string): Promise<User> {
  const alias = `${name.toLowerCase()}${counter++}.qpay.ar`;
  const password = `pw-${randomB64(9)}`;
  const mnemonic = createBip39Mnemonic();
  const keys = generateUserPQKeys();
  const secrets = { mnemonic, mlKemSecretKeyB64: keys.mlKemSecretKeyB64, mlDsaSecretKeyB64: keys.mlDsaSecretKeyB64 };
  const authSaltB64 = randomB64(16);
  const authKey = await deriveAuthKeyHex(password, authSaltB64, AUTH_ITER);
  const auth = signAction(keys.mlDsaSecretKeyB64, alias, 'register', { mlKemPublicKey: keys.mlKemPublicKeyB64 });
  const r = await api<{ token: string; account: Account }>('/api/auth/register', {
    displayName: name,
    alias,
    multisigN: 5,
    exposedDemoTaprootAddress: deriveDemoExposedTaprootAddress(mnemonic, 900),
    mlKemPublicKey: keys.mlKemPublicKeyB64,
    mlDsaPublicKey: keys.mlDsaPublicKeyB64,
    encryptedVaultBlob: await encryptVaultBlob(secrets, password),
    authSaltB64,
    authIter: AUTH_ITER,
    authVerifierHex: await sha256Hex(fromHex(authKey)),
    ...auth,
  });
  assert.equal(r.status, 201, JSON.stringify(r.data));
  await topUpAddresses(r.data.token, secrets, r.data.account, 20);
  const token = r.data.token;
  return { alias, token, secrets, password, me: async () => (await api<CryptoWorkspace>('/api/me', undefined, token)).data };
}

export const hidden = (w: CryptoWorkspace) => w.utxos.filter((u) => u.status === 'virgin' && !u.pubkeyExposed && u.scriptType === 'pq_vault');

export async function pay(from: User, toAlias: string, sats: number, inputs?: UtxoRecord[]) {
  const w = await from.me();
  return spendWithGuardian({
    token: from.token,
    secrets: from.secrets,
    account: w.account,
    inputs: inputs ?? hidden(w),
    destination: { address: await reserveAddress(from.token, toAlias), amountSats: sats },
    feeRate: 12,
  });
}
