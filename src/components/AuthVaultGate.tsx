import React, { useState } from 'react';
import { ArrowRight, FileKey, KeyRound, Lock, ShieldCheck, Upload } from 'lucide-react';
import { apiRequest } from '../lib/api';
import { createBip39Mnemonic, deriveDemoExposedTaprootAddress, isValidBip39Mnemonic } from '../lib/btcHd';
import {
  decryptVaultBlob,
  deriveAuthKeyHex,
  encryptVaultBlob,
  generateUserPQKeys,
  PQ_SPECS,
  randomB64,
  sha256Hex,
  signAction,
  signCanonicalPayload,
  VAULT_PBKDF2_ITER,
} from '../lib/pqCrypto';
import { fromHex } from '../lib/pqVault';
import { topUpAddresses } from '../lib/vaultClient';
import { Account, MultisigTier, UnlockedVaultSecrets } from '../types/wallet';

const MIN_PASSWORD = 10;

interface AuthVaultGateProps {
  onAuthenticated: (payload: {
    token: string;
    account: Account;
    secrets: UnlockedVaultSecrets;
  }) => void;
}

type AuthMode = 'register' | 'login' | 'import';

export const AuthVaultGate: React.FC<AuthVaultGateProps> = ({ onAuthenticated }) => {
  const [mode, setMode] = useState<AuthMode>('register');
  const [displayName, setDisplayName] = useState('');
  const [alias, setAlias] = useState('');
  const [pin, setPin] = useState('');
  const [multisigN, setMultisigN] = useState<MultisigTier>(5);
  const [customMnemonic, setCustomMnemonic] = useState('');
  const [keyfileContent, setKeyfileContent] = useState<{
    alias: string;
    encryptedVaultBlob: string;
  } | null>(null);
  const [keyfileName, setKeyfileName] = useState('');
  const [busy, setBusy] = useState(false);
  const [statusMessage, setStatusMessage] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  const normalizeAliasInput = (raw: string) => {
    const clean = raw
      .trim()
      .toLowerCase()
      .replace(/[^a-z0-9._-]/g, '');
    if (!clean) return '';
    return clean.includes('.') ? clean : `${clean}.qpay.ar`;
  };

  const handleRegister = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    const cleanAlias = normalizeAliasInput(alias);
    if (!displayName.trim()) {
      setError('Ingresá un nombre o etiqueta para tu bóveda.');
      return;
    }
    if (cleanAlias.length < 5) {
      setError('Elegí un Alias de al menos 3 caracteres.');
      return;
    }
    if (pin.length < MIN_PASSWORD) {
      setError(`Definí una contraseña de al menos ${MIN_PASSWORD} caracteres.`);
      return;
    }

    let mnemonic = customMnemonic.trim().toLowerCase().replace(/\s+/g, ' ');
    if (mnemonic) {
      if (!isValidBip39Mnemonic(mnemonic)) {
        setError('La frase semilla BIP-39 ingresada no es válida (verificá las 12 palabras).');
        return;
      }
    } else {
      mnemonic = createBip39Mnemonic();
    }

    setBusy(true);
    try {
      setStatusMessage('Generando llaves ML-KEM-768 y ML-DSA-65…');
      await new Promise((r) => setTimeout(r, 30));
      const keys = generateUserPQKeys();
      const secrets: UnlockedVaultSecrets = {
        mnemonic,
        mlKemSecretKeyB64: keys.mlKemSecretKeyB64,
        mlDsaSecretKeyB64: keys.mlDsaSecretKeyB64,
      };

      setStatusMessage('Cifrando semilla y llaves con PBKDF2 (600.000 iteraciones) + AES-256-GCM…');
      const encryptedVaultBlob = await encryptVaultBlob(secrets, pin);
      const authSaltB64 = randomB64(16);
      const authKeyHex = await deriveAuthKeyHex(pin, authSaltB64, VAULT_PBKDF2_ITER);
      const authVerifierHex = await sha256Hex(fromHex(authKeyHex));
      const auth = signAction(keys.mlDsaSecretKeyB64, cleanAlias, 'register', { mlKemPublicKey: keys.mlKemPublicKeyB64 });

      setStatusMessage('Creando cuenta y Guardián…');
      const res = await apiRequest<{ token: string; account: Account }>('/api/auth/register', {
        method: 'POST',
        body: {
          displayName: displayName.trim(),
          alias: cleanAlias,
          multisigN,
          exposedDemoTaprootAddress: deriveDemoExposedTaprootAddress(mnemonic, 900),
          mlKemPublicKey: keys.mlKemPublicKeyB64,
          mlDsaPublicKey: keys.mlDsaPublicKeyB64,
          encryptedVaultBlob,
          authSaltB64,
          authIter: VAULT_PBKDF2_ITER,
          authVerifierHex,
          ...auth,
        },
      });

      setStatusMessage('Derivando direcciones de bóveda en tu navegador (el servidor no ve tus llaves)…');
      await topUpAddresses(res.token, secrets, res.account, 20);
      onAuthenticated({ ...res, secrets });
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Error al crear la bóveda.');
    } finally {
      setBusy(false);
      setStatusMessage(null);
    }
  };

  const handleQuickDemoCreate = () => {
    const suffix = Math.floor(1000 + Math.random() * 8999);
    setDisplayName('Bóveda de prueba');
    setAlias(`demo.${suffix}.qpay.ar`);
    setPin(`demo-${randomB64(9)}`);
    setCustomMnemonic('');
    setError(null);
  };

  const performChallengeLogin = async (targetAlias: string, vaultBlobOverride?: string) => {
    setError(null);
    const cleanAlias = normalizeAliasInput(targetAlias);
    if (!cleanAlias || !pin) {
      setError('Ingresá tu Alias y tu contraseña.');
      return;
    }

    setBusy(true);
    try {
      setStatusMessage('Solicitando desafío al servidor…');
      const challenge = await apiRequest<{ alias: string; nonce: string; authSaltB64: string; authIter: number }>(
        '/api/auth/challenge',
        { method: 'POST', body: { alias: cleanAlias } }
      );

      let blob = vaultBlobOverride;
      if (!blob) {
        setStatusMessage('Derivando llave de acceso desde tu contraseña…');
        const authKeyHex = await deriveAuthKeyHex(pin, challenge.authSaltB64, challenge.authIter);
        const unlocked = await apiRequest<{ encryptedVaultBlob: string }>('/api/auth/unlock', {
          method: 'POST',
          body: { alias: challenge.alias, authKeyHex },
        });
        blob = unlocked.encryptedVaultBlob;
      }

      setStatusMessage('Descifrando semilla y llaves localmente…');
      const secrets = await decryptVaultBlob(blob, pin);

      setStatusMessage('Firmando desafío de acceso con ML-DSA-65…');
      const signature = signCanonicalPayload(
        { action: 'login', alias: challenge.alias, nonce: challenge.nonce },
        secrets.mlDsaSecretKeyB64
      );
      const res = await apiRequest<{ token: string; account: Account }>('/api/auth/login', {
        method: 'POST',
        body: { alias: challenge.alias, nonce: challenge.nonce, signature },
      });
      onAuthenticated({ ...res, secrets });
    } catch (err) {
      setError(err instanceof Error ? err.message : 'No se pudo desbloquear la bóveda.');
    } finally {
      setBusy(false);
      setStatusMessage(null);
    }
  };

  const handleLoginSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    void performChallengeLogin(alias);
  };

  const handleImportSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    if (!keyfileContent) {
      setError('Seleccioná un archivo de respaldo .qpaykey válido.');
      return;
    }
    void performChallengeLogin(keyfileContent.alias, keyfileContent.encryptedVaultBlob);
  };

  const handleKeyfileChange = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    try {
      const text = await file.text();
      const parsed = JSON.parse(text) as { alias?: string; encryptedVaultBlob?: string };
      if (!parsed.alias || !parsed.encryptedVaultBlob) {
        throw new Error('Estructura de respaldo inválida.');
      }
      setKeyfileContent({ alias: parsed.alias, encryptedVaultBlob: parsed.encryptedVaultBlob });
      setKeyfileName(file.name);
      setError(null);
    } catch {
      setKeyfileContent(null);
      setKeyfileName('');
      setError('El archivo seleccionado no es un respaldo .qpaykey válido.');
    }
  };

  return (
    <div className="min-h-screen bg-[#080A0F] text-[#F1F5F9] flex flex-col justify-between px-6 py-8 lg:px-14">
      <header className="max-w-6xl w-full mx-auto flex items-center justify-between gap-8 pb-8 border-b border-white/[0.08]">
        <span className="text-xl font-bold tracking-tight font-['Plus_Jakarta_Sans'] whitespace-nowrap shrink-0">
          Q-Pay AR
        </span>
        <div className="hidden md:flex items-center gap-3 text-xs text-[#94A3B8]">
          <span>Bóveda con candados SHA-256</span>
          <span aria-hidden="true">·</span>
          <span>Rescate CSV sin Guardián</span>
          <span aria-hidden="true">·</span>
          <span>ML-KEM-768 y ML-DSA-65</span>
        </div>
      </header>

      <main className="max-w-6xl w-full mx-auto my-auto py-10 grid grid-cols-1 lg:grid-cols-12 gap-12 items-stretch">
        <section className="lg:col-span-6 flex flex-col justify-between space-y-8 py-2">
          <div className="space-y-5">
            <p className="text-xs font-medium tracking-wide text-[#06B6D4]">
              Quantum Fortress v3 · sin soft fork · demo sin fondos reales
            </p>
            <h1 className="text-3xl sm:text-5xl font-bold tracking-tight leading-[1.12] text-[#F1F5F9]">
              Bitcoin que no se puede gastar solo con llaves públicas.
            </h1>
            <p className="text-base text-[#94A3B8] leading-relaxed max-w-xl">
              Cada UTXO vive en un script <span className="font-mono text-[#CBD5E1]">P2WSH</span> que exige
              dos secretos <span className="font-mono text-[#CBD5E1]">SHA-256</span> además de las firmas: uno sale
              de tu semilla y otro lo custodia el Guardián. Aunque alguien rompa las llaves con Shor, no puede
              gastar en reposo. Si el Guardián desaparece, recuperás todo solo tras una espera
              <span className="font-mono text-[#CBD5E1]"> CSV</span>. El servidor nunca ve tus llaves públicas.
            </p>
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-2 gap-6 pt-6 border-t border-white/[0.08]">
            <div>
              <p className="text-xs text-[#94A3B8]">Sobres al Guardián y notas</p>
              <p className="mt-1 text-base font-semibold text-[#F1F5F9] font-mono tabular-nums">
                {PQ_SPECS.mlKem768.name} · {PQ_SPECS.mlKem768.publicKeyBytes} B
              </p>
              <p className="mt-1 text-xs text-[#94A3B8]">{PQ_SPECS.mlKem768.standard}</p>
            </div>
            <div>
              <p className="text-xs text-[#94A3B8]">Autorización de cada operación</p>
              <p className="mt-1 text-base font-semibold text-[#F1F5F9] font-mono tabular-nums">
                {PQ_SPECS.mlDsa65.name} · {PQ_SPECS.mlDsa65.signatureBytes} B
              </p>
              <p className="mt-1 text-xs text-[#94A3B8]">{PQ_SPECS.mlDsa65.standard}</p>
            </div>
          </div>
        </section>

        <section className="lg:col-span-6 bg-[#0D1117] border border-white/[0.08] rounded-xl p-6 sm:p-8 flex flex-col justify-between">
          <div>
            <div className="flex items-center gap-1 p-1 bg-[#121822] border border-white/[0.06] rounded-lg mb-6">
              <button
                type="button"
                onClick={() => {
                  setMode('register');
                  setError(null);
                }}
                className={`flex-1 px-3 py-2 text-xs font-medium rounded-md transition-colors whitespace-nowrap shrink-0 ${
                  mode === 'register'
                    ? 'bg-[#1A2230] text-[#F1F5F9]'
                    : 'text-[#94A3B8] hover:text-[#F1F5F9]'
                }`}
              >
                Crear bóveda
              </button>
              <button
                type="button"
                onClick={() => {
                  setMode('login');
                  setError(null);
                }}
                className={`flex-1 px-3 py-2 text-xs font-medium rounded-md transition-colors whitespace-nowrap shrink-0 ${
                  mode === 'login'
                    ? 'bg-[#1A2230] text-[#F1F5F9]'
                    : 'text-[#94A3B8] hover:text-[#F1F5F9]'
                }`}
              >
                Ingresar con Alias
              </button>
              <button
                type="button"
                onClick={() => {
                  setMode('import');
                  setError(null);
                }}
                className={`flex-1 px-3 py-2 text-xs font-medium rounded-md transition-colors whitespace-nowrap shrink-0 ${
                  mode === 'import'
                    ? 'bg-[#1A2230] text-[#F1F5F9]'
                    : 'text-[#94A3B8] hover:text-[#F1F5F9]'
                }`}
              >
                Importar llave
              </button>
            </div>

            {mode === 'register' && (
              <form onSubmit={handleRegister} className="space-y-4">
                <div className="flex items-center justify-between gap-4">
                  <h2 className="text-lg font-semibold text-[#F1F5F9]">Nueva bóveda</h2>
                  <button
                    type="button"
                    onClick={handleQuickDemoCreate}
                    className="text-xs font-medium text-[#06B6D4] hover:text-[#22D3EE] transition-colors whitespace-nowrap shrink-0"
                  >
                    Autocompletar prueba
                  </button>
                </div>

                <div>
                  <label className="block text-xs font-medium text-[#94A3B8] mb-1.5">
                    Nombre o etiqueta de bóveda
                  </label>
                  <input
                    type="text"
                    value={displayName}
                    onChange={(e) => setDisplayName(e.target.value)}
                    placeholder="Ej. Bóveda Principal"
                    className="w-full px-3.5 py-2.5 bg-[#121822] border border-white/[0.08] rounded-lg text-sm text-[#F1F5F9] placeholder-[#64748B] focus:outline-none focus:border-[#06B6D4]"
                    required
                  />
                </div>

                <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                  <div>
                    <label className="block text-xs font-medium text-[#94A3B8] mb-1.5">
                      Alias P2P
                    </label>
                    <input
                      type="text"
                      value={alias}
                      onChange={(e) => setAlias(e.target.value)}
                      placeholder="satoshi.qpay.ar"
                      className="w-full px-3.5 py-2.5 bg-[#121822] border border-white/[0.08] rounded-lg text-sm font-mono text-[#F1F5F9] placeholder-[#64748B] focus:outline-none focus:border-[#06B6D4]"
                      required
                    />
                  </div>
                  <div>
                    <label className="block text-xs font-medium text-[#94A3B8] mb-1.5">
                      Contraseña de la bóveda
                    </label>
                    <div className="relative">
                      <Lock className="w-4 h-4 text-[#64748B] absolute left-3.5 top-3" />
                      <input
                        type="password"
                        value={pin}
                        onChange={(e) => setPin(e.target.value)}
                        placeholder="Mínimo 10 caracteres"
                        minLength={MIN_PASSWORD}
                        className="w-full pl-10 pr-3.5 py-2.5 bg-[#121822] border border-white/[0.08] rounded-lg text-sm font-mono text-[#F1F5F9] placeholder-[#64748B] focus:outline-none focus:border-[#06B6D4]"
                        required
                      />
                    </div>
                  </div>
                </div>

                <div>
                  <label className="block text-xs font-medium text-[#94A3B8] mb-1.5">
                    Llaves por UTXO (más llaves = más tiempo para un atacante en tránsito)
                  </label>
                  <div className="flex items-center gap-1 p-1 bg-[#121822] border border-white/[0.08] rounded-lg">
                    {([5, 10, 20] as MultisigTier[]).map((tier) => {
                      return (
                        <button
                          key={tier}
                          type="button"
                          onClick={() => setMultisigN(tier)}
                          className={`flex-1 py-2 text-xs font-mono rounded-md transition-colors ${
                            multisigN === tier
                              ? 'bg-[#1E293B] text-[#06B6D4] font-semibold'
                              : 'text-[#94A3B8]'
                          }`}
                        >
                          {tier} llaves
                        </button>
                      );
                    })}
                  </div>
                </div>

                <div>
                  <label className="block text-xs font-medium text-[#94A3B8] mb-1.5">
                    Semilla BIP-39 de 12 palabras (opcional — vacía genera nueva)
                  </label>
                  <input
                    type="text"
                    value={customMnemonic}
                    onChange={(e) => setCustomMnemonic(e.target.value)}
                    placeholder="Se generará una frase BIP-39 aleatoria de 128 bits"
                    className="w-full px-3.5 py-2 bg-[#121822] border border-white/[0.08] rounded-lg text-xs font-mono text-[#F1F5F9] placeholder-[#64748B] focus:outline-none focus:border-[#06B6D4]"
                  />
                </div>

                <button
                  type="submit"
                  disabled={busy}
                  className="w-full mt-2 px-4 py-2.5 bg-[#06B6D4] hover:bg-[#0891B2] disabled:opacity-50 text-[#080A0F] font-semibold text-sm rounded-lg transition-colors flex items-center justify-center gap-2 whitespace-nowrap"
                >
                  <ShieldCheck className="w-4 h-4" />
                  <span>{busy ? 'Generando bóveda…' : `Crear bóveda (${multisigN} llaves)`}</span>
                </button>
              </form>
            )}

            {mode === 'login' && (
              <form onSubmit={handleLoginSubmit} className="space-y-4">
                <h2 className="text-lg font-semibold text-[#F1F5F9]">Acceso por desafío ML-DSA-65</h2>
                <p className="text-xs text-[#94A3B8]">
                  Descifrá tu semilla BIP-39 y llaves privadas localmente y firmá el desafío único del servidor.
                </p>

                <div>
                  <label className="block text-xs font-medium text-[#94A3B8] mb-1.5">Alias</label>
                  <input
                    type="text"
                    value={alias}
                    onChange={(e) => setAlias(e.target.value)}
                    placeholder="satoshi.qpay.ar"
                    className="w-full px-3.5 py-2.5 bg-[#121822] border border-white/[0.08] rounded-lg text-sm font-mono text-[#F1F5F9] placeholder-[#64748B] focus:outline-none focus:border-[#06B6D4]"
                    required
                  />
                </div>

                <div>
                  <label className="block text-xs font-medium text-[#94A3B8] mb-1.5">Contraseña</label>
                  <div className="relative">
                    <KeyRound className="w-4 h-4 text-[#64748B] absolute left-3.5 top-3" />
                    <input
                      type="password"
                      value={pin}
                      onChange={(e) => setPin(e.target.value)}
                      placeholder="Tu contraseña"
                      className="w-full pl-10 pr-3.5 py-2.5 bg-[#121822] border border-white/[0.08] rounded-lg text-sm font-mono text-[#F1F5F9] placeholder-[#64748B] focus:outline-none focus:border-[#06B6D4]"
                      required
                    />
                  </div>
                </div>

                <button
                  type="submit"
                  disabled={busy}
                  className="w-full mt-2 px-4 py-2.5 bg-[#06B6D4] hover:bg-[#0891B2] disabled:opacity-50 text-[#080A0F] font-semibold text-sm rounded-lg transition-colors flex items-center justify-center gap-2 whitespace-nowrap"
                >
                  <span>{busy ? 'Verificando firma…' : 'Desbloquear bóveda'}</span>
                  <ArrowRight className="w-4 h-4" />
                </button>
              </form>
            )}

            {mode === 'import' && (
              <form onSubmit={handleImportSubmit} className="space-y-4">
                <h2 className="text-lg font-semibold text-[#F1F5F9]">Recuperar desde respaldo .qpaykey</h2>
                <p className="text-xs text-[#94A3B8]">
                  Cargá tu archivo de respaldo cifrado e ingresá la contraseña con la que protegiste tu semilla BIP-39.
                </p>

                <label className="flex flex-col items-center justify-center gap-2 px-4 py-6 bg-[#121822] border border-dashed border-white/[0.16] hover:border-[#06B6D4] rounded-lg cursor-pointer transition-colors">
                  <Upload className="w-5 h-5 text-[#06B6D4]" />
                  <span className="text-xs font-medium text-[#F1F5F9]">
                    {keyfileName ? keyfileName : 'Seleccionar archivo .qpaykey'}
                  </span>
                  <input type="file" accept=".qpaykey,.json" onChange={handleKeyfileChange} className="hidden" />
                </label>

                {keyfileContent && (
                  <div className="flex items-center gap-2 text-xs text-[#10B981] font-mono">
                    <FileKey className="w-4 h-4 shrink-0" />
                    <span>Alias detectado: {keyfileContent.alias}</span>
                  </div>
                )}

                <div>
                  <label className="block text-xs font-medium text-[#94A3B8] mb-1.5">Contraseña</label>
                  <input
                    type="password"
                    value={pin}
                    onChange={(e) => setPin(e.target.value)}
                    placeholder="Tu contraseña"
                    className="w-full px-3.5 py-2.5 bg-[#121822] border border-white/[0.08] rounded-lg text-sm font-mono text-[#F1F5F9] placeholder-[#64748B] focus:outline-none focus:border-[#06B6D4]"
                    required
                  />
                </div>

                <button
                  type="submit"
                  disabled={busy}
                  className="w-full mt-2 px-4 py-2.5 bg-[#06B6D4] hover:bg-[#0891B2] disabled:opacity-50 text-[#080A0F] font-semibold text-sm rounded-lg transition-colors flex items-center justify-center gap-2 whitespace-nowrap"
                >
                  <span>{busy ? 'Autenticando…' : 'Importar y firmar acceso'}</span>
                  <ArrowRight className="w-4 h-4" />
                </button>
              </form>
            )}

            {statusMessage && (
              <p className="mt-4 text-xs font-mono text-[#06B6D4]">{statusMessage}</p>
            )}
            {error && (
              <div className="mt-4 px-3.5 py-2.5 bg-[#EF4444]/10 border border-[#EF4444]/30 rounded-lg text-xs text-[#FCA5A5]">
                {error}
              </div>
            )}
          </div>

          <div className="mt-6 pt-4 border-t border-white/[0.06] flex items-center justify-between text-xs text-[#64748B]">
            <span>Hashlocks SHA-256 + CSV</span>
            <span className="font-mono">SHA-256 · FIPS 203/204</span>
          </div>
        </section>
      </main>

      <footer className="max-w-6xl w-full mx-auto pt-6 border-t border-white/[0.06] flex flex-col sm:flex-row items-center justify-between gap-4 text-xs text-[#64748B]">
        <span>Q-Pay AR · Bóveda Bitcoin Quantum Fortress</span>
        <span>Tu semilla y tus llaves se descifran solo en tu navegador; el Guardián nunca las ve</span>
      </footer>
    </div>
  );
};
