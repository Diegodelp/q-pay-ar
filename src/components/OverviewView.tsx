import React, { useState } from 'react';
import {
  AlertTriangle,
  ArrowDownLeft,
  ArrowUpRight,
  Check,
  Copy,
  Download,
  Layers,
  LockOpen,
  QrCode,
  Repeat,
  ShieldAlert,
  ShieldCheck,
} from 'lucide-react';
import { apiRequest } from '../lib/api';
import { deriveDemoExposedTaprootAddress } from '../lib/btcHd';
import { downloadRecoveryKit, spendWithGuardian } from '../lib/vaultClient';
import {
  formatBtcFromSats,
  formatSats,
  formatShortDate,
  formatUsdc,
  formatUsdRef,
  shortKeyPreview,
  txTypeLabel,
} from '../lib/format';
import { decapsulateMemo, signAction, verifyCanonicalPayload } from '../lib/pqCrypto';
import {
  CryptoWorkspace,
  LedgerEntry,
  SecurityMode,
  TabId,
  UnlockedVaultSecrets,
} from '../types/wallet';

interface OverviewViewProps {
  workspace: CryptoWorkspace;
  secrets: UnlockedVaultSecrets;
  token: string;
  hideBalances: boolean;
  onNavigate: (tab: TabId) => void;
  onInspectTransaction: (tx: LedgerEntry) => void;
  onRefresh: () => Promise<void>;
  onNotify: (msg: string, tone?: 'success' | 'error') => void;
}

export const OverviewView: React.FC<OverviewViewProps> = ({
  workspace,
  secrets,
  token,
  hideBalances,
  onNavigate,
  onInspectTransaction,
  onRefresh,
  onNotify,
}) => {
  const { account, utxos, ledger, rates } = workspace;
  const [copiedField, setCopiedField] = useState<'btc' | 'alias' | null>(null);
  const [receivingDemo, setReceivingDemo] = useState(false);
  const [sweeping, setSweeping] = useState(false);
  const [changingMode, setChangingMode] = useState(false);
  const [decryptedMemos, setDecryptedMemos] = useState<Record<string, string>>({});

  const totalBtcUsd = (account.btcSats + account.lightningSats) * rates.satUsd;
  const totalPortfolioUsd = totalBtcUsd + account.usdcBalance;
  const virginUnspentUtxos = utxos.filter((u) => u.status === 'virgin' && !u.pubkeyExposed);
  const exposedUnspentUtxos = utxos.filter((u) => u.status === 'virgin' && u.pubkeyExposed);
  const exposedSats = exposedUnspentUtxos.reduce((s, u) => s + u.amountSats, 0);

  const copyText = async (value: string, field: 'btc' | 'alias') => {
    await navigator.clipboard.writeText(value);
    setCopiedField(field);
    setTimeout(() => setCopiedField(null), 1600);
  };

  const handleSetSecurityMode = async (mode: SecurityMode) => {
    if (mode === account.securityMode) return;
    setChangingMode(true);
    try {
      const auth = signAction(secrets.mlDsaSecretKeyB64, account.alias, 'set_security_mode', { securityMode: mode });
      await apiRequest('/api/security/mode', { method: 'POST', token, body: { securityMode: mode, ...auth } });
      await onRefresh();
      onNotify(
        mode === 'QUANTUM_ALERT'
          ? 'Modo Crisis: UTXOs ocultos congelados; solo se pueden barrer los expuestos hacia tu bóveda.'
          : mode === 'WARNING'
            ? 'Modo Alerta: solo se permiten movimientos hacia tu propia bóveda.'
            : 'Modo Normal restablecido.'
      );
    } catch (err) {
      onNotify(err instanceof Error ? err.message : 'Error al cambiar política.', 'error');
    } finally {
      setChangingMode(false);
    }
  };

  const handleSimulateInbound = async (simulateExposed = false) => {
    setReceivingDemo(true);
    try {
      if (simulateExposed) {
        const idx = 900 + Math.min(99, utxos.filter((u) => u.scriptType === 'p2tr_exposed').length + 1);
        await apiRequest('/api/faucet/receive', {
          method: 'POST',
          token,
          body: {
            simulateExposedTaproot: true,
            taprootAddress: deriveDemoExposedTaprootAddress(secrets.mnemonic, idx),
            derivationIndex: idx,
          },
        });
        await onRefresh();
        onNotify('Llegó un UTXO Taproot con llave expuesta: barrelo a tu bóveda.');
      } else {
        const res = await apiRequest<{ sats: number; address: string }>('/api/faucet/receive', {
          method: 'POST',
          token,
          body: {},
        });
        await onRefresh();
        onNotify(`Recibidos ${formatSats(res.sats)} en ${shortKeyPreview(res.address, 10, 6)}. La dirección rotó sola.`);
      }
    } catch (err) {
      onNotify(err instanceof Error ? err.message : 'Error al simular depósito.', 'error');
    } finally {
      setReceivingDemo(false);
    }
  };

  const handleSweepExposed = async () => {
    if (exposedUnspentUtxos.length === 0) return;
    setSweeping(true);
    try {
      const res = await spendWithGuardian({
        token,
        secrets,
        account,
        inputs: exposedUnspentUtxos,
        destination: null,
        feeRate: rates.feeRateSatVb,
      });
      await onRefresh();
      onNotify(`Barrido completado: fondos movidos a una dirección nueva de tu bóveda (fee ${formatSats(res.feeSats)}).`);
    } catch (err) {
      onNotify(err instanceof Error ? err.message : 'Error en el barrido.', 'error');
    } finally {
      setSweeping(false);
    }
  };

  const handleExportKeyfile = async () => {
    try {
      await downloadRecoveryKit(token, account);
      onNotify('Kit de recuperación descargado. Guardalo junto a tu semilla.');
    } catch (err) {
      onNotify(err instanceof Error ? err.message : 'No se pudo generar el kit.', 'error');
    }
  };

  const handleDecryptRowMemo = async (tx: LedgerEntry) => {
    if (!tx.mlKemCiphertext || !tx.memoIv || !tx.encryptedMemo) return;
    try {
      const plain = await decapsulateMemo(
        {
          mlKemCiphertextB64: tx.mlKemCiphertext,
          ivB64: tx.memoIv,
          encryptedMemoB64: tx.encryptedMemo,
        },
        secrets.mlKemSecretKeyB64
      );
      setDecryptedMemos((prev) => ({ ...prev, [tx.id]: plain }));
    } catch {
      onNotify('La nota fue encapsulada para la llave ML-KEM-768 del destinatario.', 'error');
    }
  };

  return (
    <div className="space-y-6">
      {workspace.seismo.level > 0 && (
        <button
          type="button"
          onClick={() => onNavigate('seismo')}
          className="w-full text-left p-4 bg-[#EF4444]/10 border border-[#EF4444]/40 rounded-xl text-xs text-[#FCA5A5] flex items-start gap-2.5"
        >
          <AlertTriangle className="w-4 h-4 shrink-0 mt-0.5" />
          <span>
            Sismógrafo en nivel {workspace.seismo.level} ({workspace.seismo.label})
            {workspace.seismo.personalTripped ? ': tu canario personal se movió.' : ': se movió un canario de la escalera global.'}{' '}
            Tocá para ver detalles y la respuesta aplicada.
          </span>
        </button>
      )}
      <section className="bg-[#0D1117] border border-white/[0.08] rounded-xl p-5 flex flex-col lg:flex-row lg:items-center lg:justify-between gap-4">
        <div className="space-y-1">
          <div className="flex items-center gap-2 text-sm font-semibold text-[#F1F5F9]">
            {account.securityMode === 'QUANTUM_ALERT' ? (
              <ShieldAlert className="w-4 h-4 text-[#EF4444]" />
            ) : account.securityMode === 'WARNING' ? (
              <AlertTriangle className="w-4 h-4 text-[#F59E0B]" />
            ) : (
              <ShieldCheck className="w-4 h-4 text-[#10B981]" />
            )}
            <span>Política de Defensa Cuántica (firmada con ML-DSA-65)</span>
          </div>
          <p className="text-xs text-[#94A3B8]">
            {account.securityMode === 'QUANTUM_ALERT'
              ? 'UTXOs ocultos congelados por el Guardián; solo se permite barrer los expuestos hacia tu bóveda.'
              : account.securityMode === 'WARNING'
                ? 'Alerta: solo se permiten movimientos hacia tu propia bóveda (rotación y barridos).'
                : 'Operación normal. Todo envío L1 va directo a un pool privado, nunca al mempool público.'}
          </p>
        </div>

        <div className="flex items-center gap-1 p-1 bg-[#121822] border border-white/[0.08] rounded-lg shrink-0">
          {(['NORMAL', 'WARNING', 'QUANTUM_ALERT'] as SecurityMode[]).map((mode) => (
            <button
              key={mode}
              type="button"
              disabled={changingMode}
              onClick={() => void handleSetSecurityMode(mode)}
              className={`px-3 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap ${
                account.securityMode === mode
                  ? mode === 'QUANTUM_ALERT'
                    ? 'bg-[#EF4444]/20 text-[#FCA5A5]'
                    : mode === 'WARNING'
                      ? 'bg-[#F59E0B]/20 text-[#FDE68A]'
                      : 'bg-[#10B981]/20 text-[#A7F3D0]'
                  : 'text-[#94A3B8] hover:text-[#F1F5F9]'
              }`}
            >
              {mode === 'NORMAL'
                ? 'Normal'
                : mode === 'WARNING'
                  ? 'Alerta (solo a mi bóveda)'
                  : 'Crisis (congelar ocultos)'}
            </button>
          ))}
        </div>
      </section>

      {exposedUnspentUtxos.length > 0 && (
        <section className="bg-[#1A0D10] border border-[#EF4444]/40 rounded-xl p-5 flex flex-col sm:flex-row sm:items-center sm:justify-between gap-4">
          <div className="space-y-1">
            <div className="flex items-center gap-2 text-sm font-semibold text-[#FCA5A5]">
              <ShieldAlert className="w-4 h-4 shrink-0" />
              <span>
                Quantum Radar: {exposedUnspentUtxos.length} UTXO expuesto on-chain ({formatSats(exposedSats, hideBalances)})
              </span>
            </div>
            <p className="text-xs text-[#FCA5A5]/80">
              Hay fondos cuya llave pública ya es visible (Taproot o dirección reutilizada). Movelos a una dirección nueva de tu bóveda, vía pool privado.
            </p>
          </div>
          <button
            type="button"
            disabled={sweeping}
            onClick={() => void handleSweepExposed()}
            className="px-4 py-2.5 bg-[#EF4444] hover:bg-[#DC2626] disabled:opacity-50 text-white font-semibold text-xs rounded-lg transition-colors whitespace-nowrap shrink-0"
          >
            {sweeping ? 'Barriendo…' : 'Barrer a mi bóveda'}
          </button>
        </section>
      )}

      <section className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-stretch">
        <div className="lg:col-span-7 bg-[#0D1117] border border-white/[0.08] rounded-xl p-6 flex flex-col justify-between">
          <div>
            <div className="flex flex-wrap items-center justify-between gap-4">
              <span className="text-xs font-medium text-[#94A3B8]">
                Patrimonio (demo, ref. BTC {formatUsdRef(rates.btcUsd)})
              </span>
              <span className="text-xs text-[#10B981] font-medium flex items-center gap-1.5">
                <ShieldCheck className="w-3.5 h-3.5" />
                <span>
                  {virginUnspentUtxos.length} UTXOs con candado hash
                </span>
              </span>
            </div>
            <p className="mt-3 text-3xl sm:text-4xl font-bold font-mono tabular-nums tracking-tight text-[#F1F5F9]">
              {formatUsdRef(totalPortfolioUsd, hideBalances)}
            </p>
            <div className="mt-2 flex flex-wrap items-center gap-3 text-xs text-[#94A3B8]">
              <span>{account.displayName}</span>
              <span aria-hidden="true">·</span>
              <span className="font-mono tabular-nums">{account.defaultMultisigN} llaves por UTXO</span>
              <span aria-hidden="true">·</span>
              <span className="font-mono tabular-nums">{account.freeAddresses} direcciones libres</span>
            </div>
          </div>

          <div className="mt-8 pt-6 border-t border-white/[0.08] flex flex-wrap items-center gap-3">
            <button
              type="button"
              onClick={() => onNavigate('transfer')}
              className="px-4 py-2 bg-[#06B6D4] hover:bg-[#0891B2] text-[#080A0F] font-semibold text-xs rounded-lg transition-colors flex items-center gap-2 whitespace-nowrap shrink-0"
            >
              <ArrowUpRight className="w-4 h-4" />
              <span>Enviar BTC</span>
            </button>
            <button
              type="button"
              onClick={() => onNavigate('utxo')}
              className="px-4 py-2 bg-[#121822] hover:bg-[#1A2230] border border-white/[0.08] text-[#F1F5F9] font-medium text-xs rounded-lg transition-colors flex items-center gap-2 whitespace-nowrap shrink-0"
            >
              <QrCode className="w-4 h-4 text-[#06B6D4]" />
              <span>Bóveda y rescate</span>
            </button>
            <button
              type="button"
              onClick={() => onNavigate('swap')}
              className="px-4 py-2 bg-[#121822] hover:bg-[#1A2230] border border-white/[0.08] text-[#F1F5F9] font-medium text-xs rounded-lg transition-colors flex items-center gap-2 whitespace-nowrap shrink-0"
            >
              <Repeat className="w-4 h-4 text-[#06B6D4]" />
              <span>Swap LN ↔ USDC</span>
            </button>
            <button
              type="button"
              onClick={() => void handleSimulateInbound(false)}
              disabled={receivingDemo}
              className="px-4 py-2 bg-[#121822] hover:bg-[#1A2230] border border-white/[0.08] text-[#F1F5F9] font-medium text-xs rounded-lg transition-colors flex items-center gap-2 whitespace-nowrap shrink-0 disabled:opacity-50"
            >
              <ArrowDownLeft className="w-4 h-4 text-[#10B981]" />
              <span>{receivingDemo ? 'Recibiendo…' : 'Simular depósito'}</span>
            </button>
          </div>
        </div>

        <div className="lg:col-span-5 grid grid-cols-1 gap-4">
          <div className="bg-[#0D1117] border border-white/[0.08] rounded-xl p-5 flex flex-col justify-between">
            <div className="flex items-center justify-between gap-4">
              <span className="text-xs font-medium text-[#94A3B8]">
                Bitcoin L1 (bóveda PQ)
              </span>
              <span className="text-xs font-mono text-[#10B981]">
                {formatSats(account.btcSats, hideBalances)}
              </span>
            </div>
            <p className="mt-2 text-2xl font-bold font-mono tabular-nums text-[#F1F5F9]">
              {formatBtcFromSats(account.btcSats, hideBalances)}
            </p>
            <div className="mt-4 pt-3 border-t border-white/[0.06] flex items-center justify-between gap-4 text-xs">
              <div className="min-w-0">
                <span className="text-[#64748B] block">Dirección de recepción (un solo uso)</span>
                <span className="font-mono text-[#CBD5E1] truncate block">
                  {account.btcReceiveAddress ?? 'Generando direcciones…'}
                </span>
              </div>
              <button
                type="button"
                disabled={!account.btcReceiveAddress}
                onClick={() => void copyText(account.btcReceiveAddress ?? '', 'btc')}
                className="px-2.5 py-1.5 bg-[#121822] hover:bg-[#1A2230] border border-white/[0.08] rounded-md text-[#F1F5F9] flex items-center gap-1.5 whitespace-nowrap shrink-0"
              >
                {copiedField === 'btc' ? <Check className="w-3.5 h-3.5 text-[#10B981]" /> : <Copy className="w-3.5 h-3.5" />}
                <span>{copiedField === 'btc' ? 'Copiada' : 'Copiar'}</span>
              </button>
            </div>
          </div>

          <div className="bg-[#0D1117] border border-white/[0.08] rounded-xl p-5 flex flex-col justify-between">
            <div className="flex items-center justify-between gap-4">
              <span className="text-xs font-medium text-[#94A3B8]">Lightning + USDC (demo, no postcuántico)</span>
              <span className="text-xs font-mono text-[#06B6D4]">
                {formatSats(account.lightningSats, hideBalances)} LN
              </span>
            </div>
            <p className="mt-2 text-2xl font-bold font-mono tabular-nums text-[#F1F5F9]">
              {formatUsdc(account.usdcBalance, hideBalances)}
            </p>
            <div className="mt-4 pt-3 border-t border-white/[0.06] flex items-center justify-between gap-4 text-xs">
              <div className="min-w-0">
                <span className="text-[#64748B] block">Identidad P2P ML-DSA-65</span>
                <span className="font-mono text-[#CBD5E1] truncate block">{account.alias}</span>
              </div>
              <div className="flex items-center gap-2 shrink-0">
                <button
                  type="button"
                  onClick={() => void copyText(account.alias, 'alias')}
                  className="px-2.5 py-1.5 bg-[#121822] hover:bg-[#1A2230] border border-white/[0.08] rounded-md text-[#F1F5F9] flex items-center gap-1.5 whitespace-nowrap shrink-0"
                >
                  {copiedField === 'alias' ? <Check className="w-3.5 h-3.5 text-[#10B981]" /> : <Copy className="w-3.5 h-3.5" />}
                  <span>{copiedField === 'alias' ? 'Copiado' : 'Alias'}</span>
                </button>
                <button
                  type="button"
                  onClick={() => void handleExportKeyfile()}
                  className="px-2.5 py-1.5 bg-[#121822] hover:bg-[#1A2230] border border-white/[0.08] rounded-md text-[#F1F5F9] flex items-center gap-1.5 whitespace-nowrap shrink-0"
                >
                  <Download className="w-3.5 h-3.5 text-[#06B6D4]" />
                  <span>Kit de rescate</span>
                </button>
              </div>
            </div>
          </div>
        </div>
      </section>

      <section className="bg-[#0D1117] border border-white/[0.08] rounded-xl overflow-hidden">
        <div className="px-6 py-4 border-b border-white/[0.08] flex flex-wrap items-center justify-between gap-4">
          <div>
            <h2 className="text-base font-semibold text-[#F1F5F9]">Libro mayor criptográfico</h2>
            <p className="text-xs text-[#94A3B8]">
              Gastos liberados por el Guardián, rescates CSV, recepciones y auditoría ML-DSA-65.
            </p>
          </div>
          <div className="flex items-center gap-4">
            <button
              type="button"
              onClick={() => void handleSimulateInbound(true)}
              disabled={receivingDemo}
              className="text-xs font-medium text-[#F59E0B] hover:underline whitespace-nowrap shrink-0"
            >
              Simular Taproot expuesto
            </button>
            <button
              type="button"
              onClick={() => onNavigate('utxo')}
              className="text-xs font-medium text-[#CBD5E1] hover:text-[#F1F5F9] flex items-center gap-1.5 whitespace-nowrap shrink-0"
            >
              <Layers className="w-3.5 h-3.5 text-[#06B6D4]" />
              <span>Ver UTXOs ({utxos.length})</span>
            </button>
            <button
              type="button"
              onClick={() => onNavigate('inspector')}
              className="text-xs font-medium text-[#06B6D4] hover:text-[#22D3EE] whitespace-nowrap shrink-0"
            >
              Abrir Inspector PQ
            </button>
          </div>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse">
            <thead>
              <tr className="border-b border-white/[0.06] text-xs text-[#94A3B8]">
                <th className="py-3 px-6 font-medium">Operación</th>
                <th className="py-3 px-4 font-medium">Contraparte / Nota ML-KEM</th>
                <th className="py-3 px-4 font-medium">Fecha</th>
                <th className="py-3 px-4 font-medium">Firma ML-DSA-65</th>
                <th className="py-3 px-6 font-medium text-right">Monto</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-white/[0.05] text-sm">
              {ledger.map((tx) => {
                const isOutgoing =
                  tx.senderId === account.id &&
                  tx.txType !== 'swap_btc_usdc' &&
                  tx.txType !== 'swap_usdc_btc' &&
                  tx.txType !== 'btc_self_rotation' &&
                  tx.txType !== 'vault_recovery';
                const isCredit =
                  tx.txType === 'welcome_credit' ||
                  tx.txType === 'inbound_crypto' ||
                  (tx.recipientId === account.id && tx.senderId !== account.id);

                const systemEntry = !tx.mlDsaSignature;
                let verifiedLocally = false;
                try {
                  verifiedLocally = verifyCanonicalPayload(
                    JSON.parse(tx.signedPayloadJson),
                    tx.mlDsaSignature,
                    tx.senderMlDsaPublicKey
                  );
                } catch {
                  verifiedLocally = false;
                }

                const canDecrypt = Boolean(
                  tx.encryptedMemo && tx.mlKemCiphertext && tx.recipientId === account.id
                );

                return (
                  <tr key={tx.id} className="hover:bg-[#121822]/70 transition-colors">
                    <td className="py-3.5 px-6">
                      <div className="font-medium text-[#F1F5F9] whitespace-nowrap">
                        {txTypeLabel(tx.txType, isOutgoing)}
                      </div>
                      <div className="text-xs font-mono text-[#64748B] whitespace-nowrap">
                        {tx.btcTxid
                          ? `txid ${shortKeyPreview(tx.btcTxid, 10, 6)}${
                              tx.coSignedByGuardian ? ' · Guardián' : ''
                            }${
                              tx.minerReceiptSignature
                                ? ' · Túnel ML-KEM → Minero'
                                : tx.broadcastMode === 'private_pool'
                                  ? ' · Pool privado'
                                  : ''
                            }`
                          : shortKeyPreview(tx.id, 10, 4)}
                      </div>
                    </td>
                    <td className="py-3.5 px-4">
                      <div className="text-xs font-mono text-[#CBD5E1]">
                        {isOutgoing ? `→ ${tx.recipientAlias}` : `← ${tx.senderAlias}`}
                      </div>
                      {decryptedMemos[tx.id] ? (
                        <div className="mt-1 text-xs text-[#10B981]">
                          Nota descifrada: {decryptedMemos[tx.id]}
                        </div>
                      ) : canDecrypt ? (
                        <button
                          type="button"
                          onClick={() => void handleDecryptRowMemo(tx)}
                          className="mt-1 text-xs text-[#06B6D4] hover:underline flex items-center gap-1"
                        >
                          <LockOpen className="w-3 h-3" />
                          <span>Descifrar nota ML-KEM</span>
                        </button>
                      ) : tx.encryptedMemo ? (
                        <span className="mt-0.5 block text-xs text-[#64748B]">
                          Nota encapsulada para receptor
                        </span>
                      ) : null}
                    </td>
                    <td className="py-3.5 px-4 text-xs font-mono tabular-nums text-[#94A3B8] whitespace-nowrap">
                      {formatShortDate(tx.createdAt)}
                    </td>
                    <td className="py-3.5 px-4">
                      <button
                        type="button"
                        onClick={() => onInspectTransaction(tx)}
                        className={`text-xs font-mono flex items-center gap-1.5 whitespace-nowrap hover:underline ${
                          verifiedLocally ? 'text-[#10B981]' : 'text-[#F59E0B]'
                        }`}
                      >
                        <ShieldCheck className="w-3.5 h-3.5 shrink-0" />
                        <span>{systemEntry ? 'Crédito demo' : verifiedLocally ? 'Válida · Auditar' : 'Revisar'}</span>
                      </button>
                    </td>
                    <td
                      className={`py-3.5 px-6 text-right font-mono tabular-nums font-medium whitespace-nowrap ${
                        isCredit
                          ? 'text-[#10B981]'
                          : tx.txType === 'swap_btc_usdc' || tx.txType === 'swap_usdc_btc'
                            ? 'text-[#06B6D4]'
                            : 'text-[#F1F5F9]'
                      }`}
                    >
                      {isCredit ? '+' : tx.txType.startsWith('swap') || tx.txType === 'btc_self_rotation' || tx.txType === 'vault_recovery' ? '' : '-'}
                      {tx.asset === 'USDC'
                        ? formatUsdc(tx.amount, hideBalances)
                        : tx.asset === 'LN'
                          ? `${formatSats(tx.amount, hideBalances)} LN`
                          : formatSats(tx.amount, hideBalances)}
                      {tx.secondaryAmount !== null && tx.secondaryAsset && (
                        <span className="block text-xs text-[#94A3B8]">
                          →{' '}
                          {tx.secondaryAsset === 'USDC'
                            ? formatUsdc(tx.secondaryAmount, hideBalances)
                            : `${formatSats(tx.secondaryAmount, hideBalances)} LN`}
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
