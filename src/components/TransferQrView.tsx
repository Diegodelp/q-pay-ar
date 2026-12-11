import React, { useEffect, useState } from 'react';
import QRCode from 'qrcode';
import { ArrowRight, QrCode, Search, Send, ShieldAlert, ShieldCheck, Zap } from 'lucide-react';
import { apiRequest } from '../lib/api';
import { analyzeBitcoinAddress, isValidBitcoinAddress, selectUtxoGroups } from '../lib/btcHd';
import { formatSats, formatUsdc, shortKeyPreview } from '../lib/format';
import { encapsulateMemo, signAction } from '../lib/pqCrypto';
import { estimateFee, reserveAddress, spendWithGuardian } from '../lib/vaultClient';
import { CryptoWorkspace, DirectoryContact, UnlockedVaultSecrets } from '../types/wallet';

interface TransferQrViewProps {
  workspace: CryptoWorkspace;
  secrets: UnlockedVaultSecrets;
  token: string;
  onRefresh: () => Promise<void>;
  onNotify: (msg: string, tone?: 'success' | 'error') => void;
}

export const TransferQrView: React.FC<TransferQrViewProps> = ({
  workspace,
  secrets,
  token,
  onRefresh,
  onNotify,
}) => {
  const { account, utxos, contacts, rates } = workspace;
  const hiddenUtxos = utxos.filter((u) => u.status === 'virgin' && !u.pubkeyExposed && u.scriptType === 'pq_vault');

  const [l1Rail, setL1Rail] = useState<'vault' | 'submarine_swap'>('vault');
  const [selectedContact, setSelectedContact] = useState<DirectoryContact | null>(
    contacts.find((c) => c.alias === 'sofia.qpay.ar') || contacts[0] || null
  );
  const [customBtcAddr, setCustomBtcAddr] = useState('');
  const [sendSatsInput, setSendSatsInput] = useState('120000');
  const [btcMemo, setBtcMemo] = useState('Pago desde bóveda PQ');
  const [busy, setBusy] = useState(false);

  const [instantAsset, setInstantAsset] = useState<'LN' | 'USDC'>('LN');
  const [instantAmount, setInstantAmount] = useState('25000');
  const [instantMemo, setInstantMemo] = useState('Pago Lightning con nota ML-KEM');
  const [qrMode, setQrMode] = useState<'pay' | 'receive'>('pay');
  const [qrDataUrl, setQrDataUrl] = useState('');
  const [lookupInput, setLookupInput] = useState('');

  const sendSatsNum = Math.max(0, Math.round(Number(sendSatsInput) || 0));
  const usingCustom = Boolean(customBtcAddr.trim());
  const targetAudit = analyzeBitcoinAddress(customBtcAddr);

  // Selección por grupos de dirección (los UTXOs de una misma dirección se gastan juntos).
  const prelim = selectUtxoGroups(hiddenUtxos, sendSatsNum + rates.estimatedTxFeeSats);
  const feeSats = prelim.selected.length > 0 ? estimateFee(prelim.selected, 2, rates.feeRateSatVb) : rates.estimatedTxFeeSats;
  const selection = selectUtxoGroups(hiddenUtxos, sendSatsNum + feeSats);
  const selectedInputs = selection.selected;
  const canCoverBtc = selection.totalIn >= sendSatsNum + feeSats && sendSatsNum >= 546;
  const predictedChangeSats = canCoverBtc ? selection.totalIn - sendSatsNum - feeSats : 0;

  const onlyOwnMoves = account.securityMode !== 'NORMAL';

  useEffect(() => {
    if (!account.btcReceiveAddress) {
      setQrDataUrl('');
      return;
    }
    const uri = `bitcoin:${account.btcReceiveAddress}?label=${encodeURIComponent(account.alias)}`;
    QRCode.toDataURL(uri, { width: 210, margin: 2, color: { dark: '#080A0F', light: '#F1F5F9' } })
      .then(setQrDataUrl)
      .catch(() => setQrDataUrl(''));
  }, [account.alias, account.btcReceiveAddress]);

  const handleLookup = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!lookupInput.trim()) return;
    try {
      const found = await apiRequest<DirectoryContact>(
        `/api/directory/lookup?q=${encodeURIComponent(lookupInput.trim())}`,
        { token }
      );
      setSelectedContact(found);
      setCustomBtcAddr('');
      onNotify(`Contacto verificado: ${found.displayName} (${found.alias})`);
    } catch (err) {
      onNotify(err instanceof Error ? err.message : 'No encontrado.', 'error');
    }
  };

  /** Dirección de destino: la pegada a mano, o una nueva reservada del contacto (nunca reutilizada). */
  const resolveDestination = async (): Promise<string> => {
    if (usingCustom) {
      if (!isValidBitcoinAddress(customBtcAddr)) throw new Error('La dirección Bitcoin de destino no es válida.');
      return customBtcAddr.trim();
    }
    if (!selectedContact) throw new Error('Elegí un contacto o pegá una dirección.');
    return reserveAddress(token, selectedContact.alias);
  };

  const handleBitcoinSend = async (e: React.FormEvent) => {
    e.preventDefault();
    if (onlyOwnMoves && l1Rail === 'vault') {
      onNotify(`Modo ${account.securityMode}: solo podés mover fondos dentro de tu bóveda.`, 'error');
      return;
    }
    setBusy(true);
    try {
      const destination = await resolveDestination();
      if (l1Rail === 'submarine_swap') {
        if (sendSatsNum < 1000) throw new Error('El mínimo para Submarine Swap es 1.000 sats.');
        const auth = signAction(secrets.mlDsaSecretKeyB64, account.alias, 'submarine_swap', {
          recipientAddress: destination,
          sendSats: sendSatsNum,
        });
        await apiRequest('/api/btc/submarine-swap', {
          method: 'POST',
          token,
          body: { recipientAddress: destination, sendSats: sendSatsNum, ...auth },
        });
        await onRefresh();
        onNotify(`Submarine Swap (demo) hacia ${shortKeyPreview(destination, 10, 6)}.`);
        return;
      }
      if (!canCoverBtc) throw new Error('Saldo insuficiente en UTXOs ocultos para envío + fee.');
      const res = await spendWithGuardian({
        token,
        secrets,
        account,
        inputs: selectedInputs,
        destination: { address: destination, amountSats: sendSatsNum },
        feeRate: rates.feeRateSatVb,
        memo: !usingCustom && selectedContact ? { text: btcMemo.trim() || 'Pago BTC', contact: selectedContact } : undefined,
      });
      await onRefresh();
      onNotify(
        `Enviados ${formatSats(res.sentSats)} por pool privado (fee ${formatSats(res.feeSats)}). El vuelto fue a una dirección nueva.`
      );
    } catch (err) {
      onNotify(err instanceof Error ? err.message : 'Error al enviar.', 'error');
    } finally {
      setBusy(false);
    }
  };

  const handleInstantTransfer = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!selectedContact) {
      onNotify('Seleccioná un contacto o comercio.', 'error');
      return;
    }
    const numAmt = Number(instantAmount);
    if (!Number.isFinite(numAmt) || numAmt <= 0) {
      onNotify('Ingresá un monto válido.', 'error');
      return;
    }
    setBusy(true);
    try {
      const amount = instantAsset === 'LN' ? Math.round(numAmt) : Math.round(numAmt * 100) / 100;
      const kind = instantAsset === 'LN' ? 'lightning_pay' : 'usdc_send';
      const auth = signAction(secrets.mlDsaSecretKeyB64, account.alias, 'transfer', {
        asset: instantAsset,
        amount,
        recipientAlias: selectedContact.alias,
        kind,
      });
      const enc = await encapsulateMemo(
        instantMemo.trim() || `Pago ${instantAsset} a ${selectedContact.displayName}`,
        selectedContact.mlKemPublicKey
      );
      await apiRequest('/api/transfers', {
        method: 'POST',
        token,
        body: {
          recipientAlias: selectedContact.alias,
          asset: instantAsset,
          amount,
          kind,
          ...auth,
          mlKemCiphertext: enc.mlKemCiphertextB64,
          memoIv: enc.ivB64,
          encryptedMemo: enc.encryptedMemoB64,
        },
      });
      await onRefresh();
      onNotify(
        `Pago ${instantAsset === 'LN' ? formatSats(amount) : formatUsdc(amount)} a ${selectedContact.displayName} firmado con ML-DSA-65.`
      );
    } catch (err) {
      onNotify(err instanceof Error ? err.message : 'Error al enviar pago.', 'error');
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-start">
      <section className="lg:col-span-7 bg-[#0D1117] border border-white/[0.08] rounded-xl p-6 space-y-5">
        <div className="flex flex-wrap items-start justify-between gap-4">
          <div>
            <h2 className="text-lg font-semibold text-[#F1F5F9]">
              Envío Bitcoin L1
            </h2>
            <p className="text-xs text-[#94A3B8]">
              Firmás en tu navegador; el Guardián valida la transacción real y recién ahí agrega su secreto. Sale directo a un pool privado, nunca al mempool público.
            </p>
          </div>
        </div>

        <div className="flex items-center gap-1 p-1 bg-[#121822] border border-white/[0.08] rounded-lg">
          <button
            type="button"
            onClick={() => setL1Rail('vault')}
            className={`flex-1 py-2 text-xs font-medium rounded-md transition-colors ${
              l1Rail === 'vault' ? 'bg-[#1E293B] text-[#F1F5F9]' : 'text-[#94A3B8]'
            }`}
          >
            Bóveda PQ ({account.defaultMultisigN} llaves + 2 candados)
          </button>
          <button
            type="button"
            onClick={() => setL1Rail('submarine_swap')}
            className={`flex-1 py-2 text-xs font-medium rounded-md transition-colors flex items-center justify-center gap-1.5 ${
              l1Rail === 'submarine_swap' ? 'bg-[#1E293B] text-[#06B6D4]' : 'text-[#94A3B8]'
            }`}
          >
            <Zap className="w-3.5 h-3.5" />
            <span>Submarine Swap (demo)</span>
          </button>
        </div>

        <form onSubmit={handleLookup} className="flex items-center gap-2">
          <div className="relative flex-1">
            <Search className="w-4 h-4 text-[#64748B] absolute left-3.5 top-3" />
            <input
              type="text"
              value={lookupInput}
              onChange={(e) => setLookupInput(e.target.value)}
              placeholder="Buscar contacto por alias (sofia.qpay.ar) o dirección"
              className="w-full pl-10 pr-3.5 py-2.5 bg-[#121822] border border-white/[0.08] rounded-lg text-sm font-mono text-[#F1F5F9] placeholder-[#64748B] focus:outline-none focus:border-[#06B6D4]"
            />
          </div>
          <button
            type="submit"
            className="px-4 py-2.5 bg-[#121822] hover:bg-[#1A2230] border border-white/[0.08] text-xs font-medium text-[#F1F5F9] rounded-lg whitespace-nowrap shrink-0"
          >
            Buscar
          </button>
        </form>

        <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5">
          {contacts.map((c) => {
            const active = selectedContact?.id === c.id && !customBtcAddr.trim();
            return (
              <button
                key={c.id}
                type="button"
                onClick={() => {
                  setSelectedContact(c);
                  setCustomBtcAddr('');
                }}
                className={`text-left px-3.5 py-2.5 rounded-lg border transition-colors ${
                  active
                    ? 'bg-[#121822] border-[#06B6D4]'
                    : 'bg-[#080A0F]/60 border-white/[0.06] hover:border-white/[0.14]'
                }`}
              >
                <div className="text-xs font-semibold text-[#F1F5F9] truncate">{c.displayName}</div>
                <div className="text-xs font-mono text-[#94A3B8] truncate">{c.alias}</div>
              </button>
            );
          })}
        </div>

        <form onSubmit={handleBitcoinSend} className="space-y-4">
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
            <div>
              <label className="block text-xs font-medium text-[#94A3B8] mb-1.5">
                {l1Rail === 'submarine_swap'
                  ? `Monto L1 a cubrir desde LN (Disp. ${formatSats(account.lightningSats)})`
                  : `Monto a enviar en sats (Disp. ${formatSats(account.btcSats)})`}
              </label>
              <input
                type="number"
                min={l1Rail === 'submarine_swap' ? 1000 : 546}
                step={100}
                value={sendSatsInput}
                onChange={(e) => setSendSatsInput(e.target.value)}
                className="w-full px-3.5 py-2 bg-[#121822] border border-white/[0.08] rounded-lg text-sm font-mono tabular-nums text-[#F1F5F9] focus:outline-none focus:border-[#06B6D4]"
                required
              />
            </div>

            <div>
              <label className="block text-xs font-medium text-[#94A3B8] mb-1.5">
                O pegar una dirección externa
              </label>
              <input
                type="text"
                value={customBtcAddr}
                onChange={(e) => setCustomBtcAddr(e.target.value)}
                placeholder={selectedContact ? `Se reservará una dirección nueva de ${selectedContact.alias}` : 'bc1q...'}
                className="w-full px-3.5 py-2 bg-[#121822] border border-white/[0.08] rounded-lg text-xs font-mono text-[#F1F5F9] placeholder-[#64748B] focus:outline-none focus:border-[#06B6D4]"
              />
            </div>
          </div>

          {usingCustom && (
            <div
              className={`p-3 rounded-lg border text-xs flex items-start gap-2.5 ${
                targetAudit.riskLevel === 'blinded'
                  ? 'bg-[#10B981]/10 border-[#10B981]/30 text-[#A7F3D0]'
                  : targetAudit.riskLevel === 'caution_160'
                    ? 'bg-[#F59E0B]/10 border-[#F59E0B]/30 text-[#FDE68A]'
                    : 'bg-[#EF4444]/10 border-[#EF4444]/30 text-[#FCA5A5]'
              }`}
            >
              {targetAudit.riskLevel === 'blinded' ? (
                <ShieldCheck className="w-4 h-4 shrink-0 mt-0.5" />
              ) : (
                <ShieldAlert className="w-4 h-4 shrink-0 mt-0.5" />
              )}
              <div>
                <span className="font-semibold block">Radar del destino: {targetAudit.label}</span>
                <span className="opacity-90">{targetAudit.detail}</span>
              </div>
            </div>
          )}

          {l1Rail === 'vault' ? (
            <>
              {onlyOwnMoves && (
                <div className="p-3.5 bg-[#EF4444]/15 border border-[#EF4444]/40 rounded-lg text-xs text-[#FCA5A5] flex items-start gap-2">
                  <ShieldAlert className="w-4 h-4 shrink-0 mt-0.5" />
                  <span>
                    Modo {account.securityMode}: el Guardián solo libera su secreto para movimientos dentro de tu bóveda. Cambiá a Normal en Resumen para pagar a terceros.
                  </span>
                </div>
              )}

              <div className="p-4 bg-[#121822] border border-white/[0.08] rounded-lg space-y-2.5 text-xs">
                <div className="flex flex-wrap items-center justify-between gap-2 font-medium text-[#F1F5F9]">
                  <span>
                    Plan ({selection.groupsUsed <= 1 ? 'una sola dirección, sin consolidar' : `${selection.groupsUsed} direcciones`})
                  </span>
                  <span className="font-mono text-[#94A3B8]">Fee estimado {formatSats(feeSats)}</span>
                </div>
                <div className="grid grid-cols-1 sm:grid-cols-3 gap-3 pt-1">
                  <div className="p-2.5 bg-[#080A0F] border border-white/[0.06] rounded-md">
                    <span className="text-[#64748B] block">Entradas</span>
                    <span className="font-mono text-[#F59E0B] block mt-0.5">
                      {selectedInputs.length > 0
                        ? `${selectedInputs.length} UTXO · ${formatSats(selection.totalIn)}`
                        : 'Sin UTXOs'}
                    </span>
                  </div>
                  <div className="p-2.5 bg-[#080A0F] border border-white/[0.06] rounded-md">
                    <span className="text-[#64748B] block">Destino</span>
                    <span className="font-mono text-[#F1F5F9] block mt-0.5">{formatSats(sendSatsNum)}</span>
                  </div>
                  <div className="p-2.5 bg-[#080A0F] border border-[#10B981]/30 rounded-md">
                    <span className="text-[#10B981] block">Vuelto · dirección nueva</span>
                    <span className="font-mono text-[#10B981] block mt-0.5">{formatSats(predictedChangeSats)}</span>
                  </div>
                </div>
                {workspace.minerTunnel && (
                  <p className="text-[#94A3B8] pt-1">
                    Envío directo y cifrado (ML-KEM-768) a {workspace.minerTunnel.displayName}. Mientras la transacción no
                    esté en un bloque, nadie fuera del pool ve tus llaves ni tus secretos.
                  </p>
                )}
              </div>
            </>
          ) : (
            <div className="p-4 bg-[#121822] border border-[#06B6D4]/30 rounded-lg space-y-1.5 text-xs">
              <div className="font-medium text-[#06B6D4]">
                Submarine Swap (simulado)
              </div>
              <p className="text-[#94A3B8]">
                Pagás desde tu saldo Lightning ({formatSats(account.lightningSats)}); un proveedor envía on-chain (fee {formatSats(Math.max(400, Math.round(sendSatsNum * 0.005)))}). Ojo: Lightning usa llaves secp256k1 que la contraparte conoce, así que no es un riel postcuántico.
              </p>
            </div>
          )}

          {!usingCustom && l1Rail === 'vault' && (
            <div>
              <label className="block text-xs font-medium text-[#94A3B8] mb-1.5">
                Nota confidencial (encapsulada con ML-KEM-768 para el receptor)
              </label>
              <input
                type="text"
                value={btcMemo}
                onChange={(e) => setBtcMemo(e.target.value)}
                className="w-full px-3.5 py-2 bg-[#121822] border border-white/[0.08] rounded-lg text-sm text-[#F1F5F9] focus:outline-none focus:border-[#06B6D4]"
              />
            </div>
          )}

          <button
            type="submit"
            disabled={busy || (l1Rail === 'vault' && (!canCoverBtc || onlyOwnMoves))}
            className="w-full px-4 py-2.5 bg-[#06B6D4] hover:bg-[#0891B2] disabled:opacity-40 text-[#080A0F] font-semibold text-sm rounded-lg transition-colors flex items-center justify-center gap-2 whitespace-nowrap"
          >
            <Send className="w-4 h-4" />
            <span>
              {busy
                ? 'Firmando y validando con el Guardián…'
                : l1Rail === 'submarine_swap'
                  ? 'Pagar L1 vía Submarine Swap (LN → BTC)'
                  : 'Firmar y enviar por pool privado'}
            </span>
          </button>
        </form>
      </section>

      <section className="lg:col-span-5 bg-[#0D1117] border border-white/[0.08] rounded-xl p-6 space-y-5">
        <div className="flex items-center justify-between gap-4">
          <div className="flex items-center gap-2">
            <QrCode className="w-5 h-5 text-[#06B6D4]" />
            <h2 className="text-lg font-semibold text-[#F1F5F9]">Pagos rápidos (demo) y QR</h2>
          </div>
          <div className="flex items-center gap-1 p-1 bg-[#121822] border border-white/[0.08] rounded-lg">
            <button
              type="button"
              onClick={() => setQrMode('pay')}
              className={`px-3 py-1 text-xs font-medium rounded-md ${
                qrMode === 'pay' ? 'bg-[#1E293B] text-[#F1F5F9]' : 'text-[#94A3B8]'
              }`}
            >
              Pagar LN / USDC
            </button>
            <button
              type="button"
              onClick={() => setQrMode('receive')}
              className={`px-3 py-1 text-xs font-medium rounded-md ${
                qrMode === 'receive' ? 'bg-[#1E293B] text-[#F1F5F9]' : 'text-[#94A3B8]'
              }`}
            >
              QR de recepción
            </button>
          </div>
        </div>

        {qrMode === 'receive' ? (
          <div className="space-y-4">
            <p className="text-xs text-[#94A3B8]">
              Dirección de un solo uso: cuando recibe un pago, la app muestra otra nueva automáticamente.
            </p>
            <div className="flex flex-col items-center p-5 bg-[#121822] border border-white/[0.06] rounded-xl">
              {qrDataUrl && (
                <img
                  src={qrDataUrl}
                  alt={`QR Bitcoin P2WSH de ${account.alias}`}
                  className="w-48 h-48 rounded-lg"
                />
              )}
              <p className="mt-3 text-xs font-mono text-[#F1F5F9] break-all text-center">
                {account.btcReceiveAddress ?? 'Generando direcciones…'}
              </p>
              <p className="mt-1 text-xs text-[#10B981] flex items-center gap-1">
                <ShieldCheck className="w-3.5 h-3.5" />
                <span>{account.freeAddresses} direcciones libres de reserva</span>
              </p>
            </div>
          </div>
        ) : (
          <form onSubmit={(e) => void handleInstantTransfer(e)} className="space-y-4">
            <p className="text-xs text-[#94A3B8]">
              Riel simulado para pagos chicos. En la red real Lightning y USDC dependen de llaves de curva elíptica: no son postcuánticos.
            </p>
            <div className="flex items-center gap-1 p-1 bg-[#121822] border border-white/[0.08] rounded-lg">
              <button
                type="button"
                onClick={() => {
                  setInstantAsset('LN');
                  setInstantAmount('25000');
                }}
                className={`flex-1 py-1.5 text-xs font-mono font-medium rounded-md ${
                  instantAsset === 'LN' ? 'bg-[#1E293B] text-[#F1F5F9]' : 'text-[#94A3B8]'
                }`}
              >
                Lightning ({formatSats(account.lightningSats)})
              </button>
              <button
                type="button"
                onClick={() => {
                  setInstantAsset('USDC');
                  setInstantAmount('45');
                }}
                className={`flex-1 py-1.5 text-xs font-mono font-medium rounded-md ${
                  instantAsset === 'USDC' ? 'bg-[#1E293B] text-[#F1F5F9]' : 'text-[#94A3B8]'
                }`}
              >
                USDC ({formatUsdc(account.usdcBalance)})
              </button>
            </div>

            <div>
              <label className="block text-xs font-medium text-[#94A3B8] mb-1.5">
                {instantAsset === 'LN' ? 'Importe en satoshis (LN HTLC)' : 'Importe en USDC'}
              </label>
              <input
                type="number"
                step={instantAsset === 'LN' ? '1' : '0.01'}
                min="1"
                value={instantAmount}
                onChange={(e) => setInstantAmount(e.target.value)}
                className="w-full px-3.5 py-2 bg-[#121822] border border-white/[0.08] rounded-lg text-sm font-mono tabular-nums text-[#F1F5F9] focus:outline-none focus:border-[#06B6D4]"
                required
              />
            </div>

            <div>
              <label className="block text-xs font-medium text-[#94A3B8] mb-1.5">
                Concepto cifrado (ML-KEM-768)
              </label>
              <input
                type="text"
                value={instantMemo}
                onChange={(e) => setInstantMemo(e.target.value)}
                className="w-full px-3.5 py-2 bg-[#121822] border border-white/[0.08] rounded-lg text-sm text-[#F1F5F9] focus:outline-none focus:border-[#06B6D4]"
              />
            </div>

            <button
              type="submit"
              disabled={busy || !selectedContact}
              className="w-full px-4 py-2.5 bg-[#06B6D4] hover:bg-[#0891B2] disabled:opacity-50 text-[#080A0F] font-semibold text-sm rounded-lg transition-colors flex items-center justify-center gap-2 whitespace-nowrap"
            >
              <span>Enviar a {selectedContact?.displayName || 'destino'}</span>
              <ArrowRight className="w-4 h-4" />
            </button>
          </form>
        )}
      </section>
    </div>
  );
};
