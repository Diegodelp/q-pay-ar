import React, { useState } from 'react';
import { ArrowLeftRight } from 'lucide-react';
import { apiRequest } from '../lib/api';
import { formatSats, formatUsdc, formatUsdRef } from '../lib/format';
import { signAction } from '../lib/pqCrypto';
import { CryptoWorkspace, UnlockedVaultSecrets } from '../types/wallet';

interface SwapViewProps {
  workspace: CryptoWorkspace;
  secrets: UnlockedVaultSecrets;
  token: string;
  onRefresh: () => Promise<void>;
  onNotify: (msg: string, tone?: 'success' | 'error') => void;
}

export const SwapView: React.FC<SwapViewProps> = ({
  workspace,
  secrets,
  token,
  onRefresh,
  onNotify,
}) => {
  const { account, rates } = workspace;
  const [direction, setDirection] = useState<'LN_TO_USDC' | 'USDC_TO_LN'>('LN_TO_USDC');
  const [amountInput, setAmountInput] = useState('40000');
  const [busy, setBusy] = useState(false);

  const numericAmount = Number(amountInput) || 0;
  const estimatedOut =
    direction === 'LN_TO_USDC'
      ? numericAmount * rates.satUsd
      : Math.round(numericAmount / rates.satUsd);

  const handleSwap = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!Number.isFinite(numericAmount) || numericAmount <= 0) {
      onNotify('Ingresá un monto válido.', 'error');
      return;
    }
    setBusy(true);
    try {
      // El servidor redondea igual: LN en sats enteros, USDC a 2 decimales. La firma cubre el valor exacto.
      const amount = direction === 'LN_TO_USDC' ? Math.round(numericAmount) : Math.round(numericAmount * 100) / 100;
      const auth = signAction(secrets.mlDsaSecretKeyB64, account.alias, 'crypto_swap', { direction, amount });
      await apiRequest('/api/swap', { method: 'POST', token, body: { direction, amount, ...auth } });
      await onRefresh();
      onNotify('Swap (demo) ejecutado y firmado con ML-DSA-65.');
    } catch (err) {
      onNotify(err instanceof Error ? err.message : 'Error al ejecutar el swap.', 'error');
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="max-w-2xl bg-[#0D1117] border border-white/[0.08] rounded-xl p-6 space-y-6">
      <div className="flex items-start justify-between gap-4">
        <div>
          <h2 className="text-lg font-semibold text-[#F1F5F9]">Swap Instantáneo BTC (LN) ↔ USDC</h2>
          <p className="text-xs text-[#94A3B8]">
            Conversión sin exposición de llaves L1 en blockchain, firmada con ML-DSA-65.
          </p>
        </div>
        <span className="text-xs font-mono text-[#06B6D4] whitespace-nowrap">
          1 BTC = {formatUsdRef(rates.btcUsd)}
        </span>
      </div>

      <div className="flex items-center gap-1 p-1 bg-[#121822] border border-white/[0.08] rounded-lg">
        <button
          type="button"
          onClick={() => {
            setDirection('LN_TO_USDC');
            setAmountInput('40000');
          }}
          className={`flex-1 py-2 text-xs font-medium rounded-md transition-colors ${
            direction === 'LN_TO_USDC' ? 'bg-[#1E293B] text-[#F1F5F9]' : 'text-[#94A3B8]'
          }`}
        >
          Pasar Lightning sats a USDC
        </button>
        <button
          type="button"
          onClick={() => {
            setDirection('USDC_TO_LN');
            setAmountInput('50');
          }}
          className={`flex-1 py-2 text-xs font-medium rounded-md transition-colors ${
            direction === 'USDC_TO_LN' ? 'bg-[#1E293B] text-[#F1F5F9]' : 'text-[#94A3B8]'
          }`}
        >
          Pasar USDC a Lightning sats
        </button>
      </div>

      <form onSubmit={handleSwap} className="space-y-4">
        <div>
          <label className="block text-xs font-medium text-[#94A3B8] mb-1.5">
            {direction === 'LN_TO_USDC'
              ? `Satoshis LN a convertir (Disp. ${formatSats(account.lightningSats)})`
              : `USDC a convertir (Disp. ${formatUsdc(account.usdcBalance)})`}
          </label>
          <input
            type="number"
            step={direction === 'LN_TO_USDC' ? '1' : '0.01'}
            min="1"
            value={amountInput}
            onChange={(e) => setAmountInput(e.target.value)}
            className="w-full px-3.5 py-2.5 bg-[#121822] border border-white/[0.08] rounded-lg text-sm font-mono tabular-nums text-[#F1F5F9] focus:outline-none focus:border-[#06B6D4]"
            required
          />
        </div>

        <div className="p-4 bg-[#080A0F]/70 border border-white/[0.06] rounded-lg flex items-center justify-between gap-4">
          <span className="text-xs text-[#94A3B8]">Recibís neto estimado</span>
          <span className="text-xl font-bold font-mono tabular-nums text-[#10B981]">
            {direction === 'LN_TO_USDC' ? formatUsdc(estimatedOut) : `${formatSats(estimatedOut)} LN`}
          </span>
        </div>

        <button
          type="submit"
          disabled={busy}
          className="w-full px-4 py-2.5 bg-[#06B6D4] hover:bg-[#0891B2] disabled:opacity-50 text-[#080A0F] font-semibold text-sm rounded-lg transition-colors flex items-center justify-center gap-2 whitespace-nowrap"
        >
          <ArrowLeftRight className="w-4 h-4" />
          <span>{busy ? 'Ejecutando swap…' : 'Confirmar swap con ML-DSA-65'}</span>
        </button>
      </form>
    </div>
  );
};
