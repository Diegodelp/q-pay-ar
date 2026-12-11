import React, { useState } from 'react';
import { Check, Copy, Eye, EyeOff, LifeBuoy, Radar, RefreshCw, ShieldAlert, ShieldCheck } from 'lucide-react';
import { apiRequest } from '../lib/api';
import { analyzeBitcoinAddress, isValidBitcoinAddress } from '../lib/btcHd';
import { formatSats, shortKeyPreview } from '../lib/format';
import { signAction } from '../lib/pqCrypto';
import { recoverWithoutGuardian } from '../lib/vaultClient';
import { CryptoWorkspace, MultisigTier, UnlockedVaultSecrets, UtxoRecord } from '../types/wallet';

interface UtxoVaultViewProps {
  workspace: CryptoWorkspace;
  secrets: UnlockedVaultSecrets;
  token: string;
  onRefresh: () => Promise<void>;
  onNotify: (msg: string, tone?: 'success' | 'error') => void;
}

const TIER_OPTIONS: Array<{ tier: MultisigTier; label: string; hint: string }> = [
  { tier: 5, label: '5 llaves', hint: 'Fee menor' },
  { tier: 10, label: '10 llaves', hint: 'Más tiempo en tránsito' },
  { tier: 20, label: '20 llaves', hint: 'Máximo de CHECKMULTISIG' },
];

function formatWait(blocks: number, secondsPerBlock: number) {
  const seconds = blocks * secondsPerBlock;
  if (seconds < 3600) return `${Math.ceil(seconds / 60)} min`;
  if (seconds < 86400 * 2) return `${Math.ceil(seconds / 3600)} h`;
  return `${Math.ceil(seconds / 86400)} días`;
}

export const UtxoVaultView: React.FC<UtxoVaultViewProps> = ({ workspace, secrets, token, onRefresh, onNotify }) => {
  const { account, utxos, rates, chain } = workspace;
  const [showMnemonic, setShowMnemonic] = useState(false);
  const [copiedSeed, setCopiedSeed] = useState(false);
  const [rotating, setRotating] = useState(false);
  const [updatingTier, setUpdatingTier] = useState(false);
  const [recovering, setRecovering] = useState<string | null>(null);
  const [recoveryDest, setRecoveryDest] = useState('');
  const [radarInput, setRadarInput] = useState(account.btcReceiveAddress ?? '');
  const radarAudit = analyzeBitcoinAddress(radarInput);

  const unspent = utxos.filter((u) => u.status === 'virgin');

  const handleSetMultisigTier = async (tier: MultisigTier) => {
    if (tier === account.defaultMultisigN) return;
    setUpdatingTier(true);
    try {
      const auth = signAction(secrets.mlDsaSecretKeyB64, account.alias, 'set_multisig_tier', { defaultMultisigN: tier });
      await apiRequest('/api/security/mode', { method: 'POST', token, body: { defaultMultisigN: tier, ...auth } });
      await onRefresh();
      onNotify(`Las próximas direcciones usarán ${tier} llaves. Las ya generadas mantienen su nivel.`);
    } catch (err) {
      onNotify(err instanceof Error ? err.message : 'No se pudo actualizar el nivel.', 'error');
    } finally {
      setUpdatingTier(false);
    }
  };

  const handleRotateReceiveAddress = async () => {
    setRotating(true);
    try {
      const auth = signAction(secrets.mlDsaSecretKeyB64, account.alias, 'rotate_receive');
      const res = await apiRequest<{ btcReceiveAddress: string | null }>('/api/vault/rotate-receive', {
        method: 'POST',
        token,
        body: auth,
      });
      await onRefresh();
      if (res.btcReceiveAddress) setRadarInput(res.btcReceiveAddress);
      onNotify('Dirección de recepción rotada. La anterior queda retirada y no se vuelve a usar.');
    } catch (err) {
      onNotify(err instanceof Error ? err.message : 'No se pudo rotar la dirección.', 'error');
    } finally {
      setRotating(false);
    }
  };

  const handleRecovery = async (utxo: UtxoRecord) => {
    const group = unspent.filter((u) => u.address === utxo.address);
    const destination = recoveryDest.trim() || account.btcReceiveAddress || '';
    if (!isValidBitcoinAddress(destination)) {
      onNotify('Indicá una dirección de destino válida para el rescate.', 'error');
      return;
    }
    setRecovering(utxo.address);
    try {
      const res = await recoverWithoutGuardian({
        token,
        secrets,
        account,
        inputs: group,
        destinationAddress: destination,
        feeRate: rates.feeRateSatVb,
        csvBlocks: chain.recoveryCsvBlocks,
      });
      await onRefresh();
      onNotify(`Rescate sin Guardián enviado (${shortKeyPreview(res.txid, 10, 6)}), fee ${formatSats(res.feeSats)}.`);
    } catch (err) {
      onNotify(err instanceof Error ? err.message : 'Error en el rescate.', 'error');
    } finally {
      setRecovering(null);
    }
  };

  const copyMnemonic = async () => {
    await navigator.clipboard.writeText(secrets.mnemonic);
    setCopiedSeed(true);
    setTimeout(() => setCopiedSeed(false), 1800);
  };

  const words = secrets.mnemonic.split(' ');

  return (
    <div className="space-y-6">
      <section className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-start">
        <div className="lg:col-span-6 bg-[#0D1117] border border-white/[0.08] rounded-xl p-6 space-y-5">
          <div className="flex items-start justify-between gap-4">
            <div>
              <h2 className="text-base font-semibold text-[#F1F5F9]">Bóveda PQ ({account.defaultMultisigN} llaves por UTXO)</h2>
              <p className="text-xs text-[#94A3B8]">
                Cada dirección exige tu secreto SHA-256, el del Guardián (o esperar {chain.recoveryCsvBlocks.toLocaleString('es-AR')} bloques) y {account.defaultMultisigN} firmas.
              </p>
            </div>
            <button
              type="button"
              onClick={() => void handleRotateReceiveAddress()}
              disabled={rotating}
              className="px-3 py-2 bg-[#121822] hover:bg-[#1A2230] border border-white/[0.1] rounded-lg text-xs font-medium text-[#F1F5F9] flex items-center gap-1.5 whitespace-nowrap shrink-0"
            >
              <RefreshCw className={`w-3.5 h-3.5 text-[#06B6D4] ${rotating ? 'animate-spin' : ''}`} />
              <span>{rotating ? 'Rotando…' : 'Rotar dirección'}</span>
            </button>
          </div>

          <div className="p-4 bg-[#121822] border border-white/[0.06] rounded-lg space-y-1.5">
            <span className="text-xs text-[#94A3B8] block">Dirección de recepción actual (un solo uso)</span>
            <p className="font-mono text-xs text-[#06B6D4] break-all">{account.btcReceiveAddress ?? 'Generando…'}</p>
          </div>

          <div className="space-y-2">
            <span className="text-xs font-medium text-[#94A3B8] block">Llaves para las próximas direcciones</span>
            <div className="grid grid-cols-3 gap-2">
              {TIER_OPTIONS.map((opt) => {
                const active = account.defaultMultisigN === opt.tier;
                return (
                  <button
                    key={opt.tier}
                    type="button"
                    disabled={updatingTier}
                    onClick={() => void handleSetMultisigTier(opt.tier)}
                    className={`p-2.5 rounded-lg border text-left transition-colors ${
                      active
                        ? 'bg-[#06B6D4]/10 border-[#06B6D4] text-[#F1F5F9]'
                        : 'bg-[#121822] border-white/[0.06] text-[#94A3B8] hover:text-[#F1F5F9]'
                    }`}
                  >
                    <span className="text-xs font-semibold block">{opt.label}</span>
                    <span className="text-[11px] text-[#64748B] block mt-0.5">{opt.hint}</span>
                  </button>
                );
              })}
            </div>
          </div>

          <div className="grid grid-cols-3 gap-3 text-xs">
            <div className="p-3 bg-[#080A0F]/60 border border-white/[0.06] rounded-lg">
              <span className="text-[#94A3B8] block">Ocultos</span>
              <span className="mt-1 text-lg font-bold font-mono tabular-nums text-[#10B981] block">
                {unspent.filter((u) => !u.pubkeyExposed).length}
              </span>
            </div>
            <div className="p-3 bg-[#080A0F]/60 border border-white/[0.06] rounded-lg">
              <span className="text-[#94A3B8] block">Expuestos</span>
              <span className="mt-1 text-lg font-bold font-mono tabular-nums text-[#EF4444] block">
                {unspent.filter((u) => u.pubkeyExposed).length}
              </span>
            </div>
            <div className="p-3 bg-[#080A0F]/60 border border-white/[0.06] rounded-lg">
              <span className="text-[#94A3B8] block">Direcciones libres</span>
              <span className="mt-1 text-lg font-bold font-mono tabular-nums text-[#F1F5F9] block">
                {account.freeAddresses}
              </span>
            </div>
          </div>
        </div>

        <div className="lg:col-span-6 space-y-6">
          <div className="bg-[#0D1117] border border-white/[0.08] rounded-xl p-6 space-y-4">
            <div className="flex items-center gap-2">
              <Radar className="w-4 h-4 text-[#06B6D4]" />
              <h2 className="text-base font-semibold text-[#F1F5F9]">Radar de direcciones</h2>
            </div>
            <input
              type="text"
              value={radarInput}
              onChange={(e) => setRadarInput(e.target.value)}
              placeholder="bc1q... o bc1p..."
              aria-label="Dirección a analizar"
              className="w-full px-3.5 py-2.5 bg-[#121822] border border-white/[0.08] rounded-lg text-xs font-mono text-[#F1F5F9] focus:outline-none focus:border-[#06B6D4]"
            />
            <div
              className={`p-3.5 rounded-lg border text-xs space-y-1 ${
                radarAudit.riskLevel === 'blinded'
                  ? 'bg-[#10B981]/10 border-[#10B981]/30 text-[#A7F3D0]'
                  : radarAudit.riskLevel === 'critical_exposed'
                    ? 'bg-[#EF4444]/10 border-[#EF4444]/30 text-[#FCA5A5]'
                    : radarAudit.riskLevel === 'caution_160'
                      ? 'bg-[#F59E0B]/10 border-[#F59E0B]/30 text-[#FDE68A]'
                      : 'bg-[#121822] border-white/[0.08] text-[#94A3B8]'
              }`}
            >
              <div className="font-semibold">{radarAudit.label}</div>
              <p className="leading-relaxed opacity-90">{radarAudit.detail}</p>
            </div>
          </div>

          <div className="bg-[#0D1117] border border-white/[0.08] rounded-xl p-6 space-y-4">
            <div className="flex items-center justify-between gap-4">
              <div>
                <h2 className="text-base font-semibold text-[#F1F5F9]">Semilla BIP-39</h2>
                <p className="text-xs text-[#94A3B8]">
                  Junto al kit de rescate (Resumen → Kit de rescate) alcanza para recuperar todo sin el Guardián, tras la espera CSV.
                </p>
              </div>
              <div className="flex items-center gap-2 shrink-0">
                <button
                  type="button"
                  onClick={() => setShowMnemonic((v) => !v)}
                  className="px-3 py-1.5 bg-[#121822] border border-white/[0.08] rounded-lg text-xs text-[#F1F5F9] flex items-center gap-1.5 whitespace-nowrap"
                >
                  {showMnemonic ? <EyeOff className="w-3.5 h-3.5" /> : <Eye className="w-3.5 h-3.5" />}
                  <span>{showMnemonic ? 'Ocultar' : 'Revelar'}</span>
                </button>
                {showMnemonic && (
                  <button
                    type="button"
                    onClick={() => void copyMnemonic()}
                    className="px-3 py-1.5 bg-[#121822] border border-white/[0.08] rounded-lg text-xs text-[#F1F5F9] flex items-center gap-1.5 whitespace-nowrap"
                  >
                    {copiedSeed ? <Check className="w-3.5 h-3.5 text-[#10B981]" /> : <Copy className="w-3.5 h-3.5" />}
                    <span>{copiedSeed ? 'Copiada' : 'Copiar'}</span>
                  </button>
                )}
              </div>
            </div>
            <div className="grid grid-cols-3 sm:grid-cols-4 gap-2">
              {words.map((w, idx) => (
                <div
                  key={`${idx}-${w}`}
                  className="px-2.5 py-2 bg-[#121822] border border-white/[0.06] rounded-md text-xs font-mono flex items-center gap-1.5"
                >
                  <span className="text-[#64748B] tabular-nums">{idx + 1}.</span>
                  <span className="text-[#F1F5F9] truncate">{showMnemonic ? w : '•••••'}</span>
                </div>
              ))}
            </div>
          </div>
        </div>
      </section>

      <section className="bg-[#0D1117] border border-white/[0.08] rounded-xl overflow-hidden">
        <div className="px-6 py-4 border-b border-white/[0.08] flex flex-col lg:flex-row lg:items-end lg:justify-between gap-4">
          <div>
            <h3 className="text-base font-semibold text-[#F1F5F9]">UTXOs y rescate sin Guardián</h3>
            <p className="text-xs text-[#94A3B8]">
              Bloque simulado #{chain.height.toLocaleString('es-AR')} · 1 bloque = {chain.simSecondsPerBlock} s. La rama de rescate se habilita
              cuando el UTXO cumple {chain.recoveryCsvBlocks.toLocaleString('es-AR')} bloques.
            </p>
          </div>
          <input
            type="text"
            value={recoveryDest}
            onChange={(e) => setRecoveryDest(e.target.value)}
            placeholder="Destino del rescate (vacío = tu dirección actual)"
            aria-label="Destino del rescate"
            className="w-full lg:w-96 px-3 py-2 bg-[#121822] border border-white/[0.08] rounded-lg text-xs font-mono text-[#F1F5F9] focus:outline-none focus:border-[#06B6D4]"
          />
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse text-xs">
            <thead>
              <tr className="border-b border-white/[0.06] text-[#94A3B8]">
                <th className="py-3 px-6 font-medium">Tipo / Slot</th>
                <th className="py-3 px-4 font-medium">Dirección</th>
                <th className="py-3 px-4 font-medium">Estado</th>
                <th className="py-3 px-4 font-medium">Exposición</th>
                <th className="py-3 px-4 font-medium text-right">Saldo</th>
                <th className="py-3 px-6 font-medium text-right">Rescate CSV</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-white/[0.05] font-mono">
              {utxos.map((u) => {
                const isVault = u.scriptType === 'pq_vault';
                const remaining = Math.max(0, chain.recoveryCsvBlocks - u.ageBlocks);
                return (
                  <tr key={u.id} className="hover:bg-[#121822]/70">
                    <td className="py-3 px-6 text-[#94A3B8]">
                      <div className="tabular-nums text-[#F1F5F9]">
                        {isVault ? `Bóveda PQ · ${u.multisigN} llaves` : 'Taproot P2TR (demo)'}
                      </div>
                      <div className="text-[11px] text-[#64748B] tabular-nums">Slot #{u.derivationIndex}</div>
                    </td>
                    <td className="py-3 px-4 text-[#F1F5F9]">{shortKeyPreview(u.address, 14, 10)}</td>
                    <td className="py-3 px-4 font-sans">
                      {u.status === 'virgin' ? (
                        <span className={`font-medium ${u.pubkeyExposed ? 'text-[#EF4444]' : 'text-[#10B981]'}`}>
                          {u.pubkeyExposed ? 'Expuesto (barrer)' : 'Disponible'}
                        </span>
                      ) : (
                        <span className="text-[#64748B]">Gastado</span>
                      )}
                    </td>
                    <td className="py-3 px-4 font-sans">
                      {u.pubkeyExposed ? (
                        <span className="text-[#F59E0B] flex items-center gap-1.5">
                          <ShieldAlert className="w-3.5 h-3.5 shrink-0" />
                          <span>{isVault ? 'Script revelado al gastar' : 'Llave visible en reposo'}</span>
                        </span>
                      ) : (
                        <span className="text-[#10B981] flex items-center gap-1.5">
                          <ShieldCheck className="w-3.5 h-3.5 shrink-0" />
                          <span>Oculto + 2 candados hash</span>
                        </span>
                      )}
                    </td>
                    <td className="py-3 px-4 text-right tabular-nums text-[#F1F5F9]">
                      {u.status === 'virgin' ? formatSats(u.amountSats) : '0 sats'}
                    </td>
                    <td className="py-3 px-6 text-right font-sans">
                      {u.status !== 'virgin' || !isVault ? (
                        <span className="text-[11px] text-[#64748B]">—</span>
                      ) : remaining === 0 ? (
                        <button
                          type="button"
                          disabled={Boolean(recovering)}
                          onClick={() => void handleRecovery(u)}
                          className="px-2.5 py-1.5 bg-[#F59E0B]/15 hover:bg-[#F59E0B]/25 border border-[#F59E0B]/40 rounded-md text-[11px] font-medium text-[#FDE68A] inline-flex items-center gap-1.5 whitespace-nowrap"
                        >
                          <LifeBuoy className="w-3.5 h-3.5" />
                          <span>{recovering === u.address ? 'Rescatando…' : 'Rescatar sin Guardián'}</span>
                        </button>
                      ) : (
                        <span className="text-[11px] text-[#64748B] tabular-nums">
                          en {remaining.toLocaleString('es-AR')} bloques (~{formatWait(remaining, chain.simSecondsPerBlock)})
                        </span>
                      )}
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      </section>
    </div>
  );
};
