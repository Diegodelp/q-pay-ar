import React, { useEffect, useState } from 'react';
import {
  Check,
  ChevronDown,
  ChevronUp,
  Copy,
  Lock,
  LockOpen,
  ShieldAlert,
  ShieldCheck,
} from 'lucide-react';
import { formatShortDate, shortKeyPreview, txTypeLabel } from '../lib/format';
import {
  decapsulateMemo,
  encapsulateMemo,
  keyFingerprint,
  PQ_SPECS,
  signCanonicalPayload,
  verifyCanonicalPayload,
} from '../lib/pqCrypto';
import { CryptoWorkspace, LedgerEntry, UnlockedVaultSecrets } from '../types/wallet';

interface InspectorViewProps {
  workspace: CryptoWorkspace;
  secrets: UnlockedVaultSecrets;
  selectedTx: LedgerEntry | null;
  onSelectTx: (tx: LedgerEntry) => void;
}

export const InspectorView: React.FC<InspectorViewProps> = ({
  workspace,
  secrets,
  selectedTx,
  onSelectTx,
}) => {
  const { account, ledger } = workspace;
  const activeTx = selectedTx || ledger[0] || null;

  const [kemFp, setKemFp] = useState('Calculando…');
  const [dsaFp, setDsaFp] = useState('Calculando…');
  const [copiedWhich, setCopiedWhich] = useState<string | null>(null);

  const [tamperMode, setTamperMode] = useState(false);
  const [showRawHex, setShowRawHex] = useState(false);
  const [showMinerTunnel, setShowMinerTunnel] = useState(false);
  const [decryptedTxMemo, setDecryptedTxMemo] = useState<string | null>(null);
  const [decryptError, setDecryptError] = useState<string | null>(null);

  const [sandboxInput, setSandboxInput] = useState(
    'Autorización de gasto · 120.000 sats · bóveda PQ'
  );
  const [sandboxSig, setSandboxSig] = useState<string | null>(null);
  const [sandboxVerified, setSandboxVerified] = useState<boolean | null>(null);
  const [sandboxKemOut, setSandboxKemOut] = useState<{
    mlKemCiphertextB64: string;
    ivB64: string;
    encryptedMemoB64: string;
  } | null>(null);
  const [sandboxDecrypted, setSandboxDecrypted] = useState<string | null>(null);

  useEffect(() => {
    void keyFingerprint(account.mlKemPublicKey).then(setKemFp);
    void keyFingerprint(account.mlDsaPublicKey).then(setDsaFp);
  }, [account.mlKemPublicKey, account.mlDsaPublicKey]);

  useEffect(() => {
    setTamperMode(false);
    setShowRawHex(false);
    setShowMinerTunnel(false);
    setDecryptedTxMemo(null);
    setDecryptError(null);
  }, [activeTx?.id]);

  const copyKey = async (text: string, label: string) => {
    await navigator.clipboard.writeText(text);
    setCopiedWhich(label);
    setTimeout(() => setCopiedWhich(null), 1500);
  };

  interface ReceiptInput {
    inputIndex: number;
    kind: 'vault' | 'p2tr';
    path: 'guardian' | 'recovery' | 'taproot_key';
    multisigN: number;
    scriptHashMatched: boolean;
    userHashlock: boolean | null;
    guardianHashlock: boolean | null;
    csvSatisfied: boolean | null;
    sigsVerified: number;
    sigsRequired: number;
    sighashHex: string;
  }

  let txPayloadValid = false;
  let inspectedPayloadDisplay = '';
  let minerReceiptValid = false;
  let minerReceiptDisplay = '';
  let receiptInputs: ReceiptInput[] = [];
  if (activeTx) {
    try {
      const parsed = JSON.parse(activeTx.signedPayloadJson) as Record<string, unknown>;
      const effectivePayload = tamperMode
        ? {
            ...parsed,
            ...(parsed.amount !== undefined ? { amount: Number(parsed.amount) + 100000 } : {}),
            ...(parsed.amountSats !== undefined ? { amountSats: Number(parsed.amountSats) + 100000 } : {}),
            ...(parsed.sendSats !== undefined ? { sendSats: Number(parsed.sendSats) + 100000 } : {}),
            ...(parsed.amount === undefined && parsed.amountSats === undefined && parsed.sendSats === undefined
              ? { tampered: true }
              : {}),
          }
        : parsed;
      inspectedPayloadDisplay = JSON.stringify(effectivePayload, null, 2);
      txPayloadValid = verifyCanonicalPayload(
        effectivePayload,
        activeTx.mlDsaSignature,
        activeTx.senderMlDsaPublicKey
      );
    } catch {
      inspectedPayloadDisplay = activeTx.signedPayloadJson;
      txPayloadValid = false;
    }

    if (activeTx.minerReceiptPayloadJson && activeTx.minerReceiptSignature && activeTx.minerReceiptPubkey) {
      try {
        const parsedReceipt = JSON.parse(activeTx.minerReceiptPayloadJson) as Record<string, unknown>;
        minerReceiptDisplay = JSON.stringify(parsedReceipt, null, 2);
        minerReceiptValid = verifyCanonicalPayload(
          parsedReceipt,
          activeTx.minerReceiptSignature,
          activeTx.minerReceiptPubkey
        );
        if (Array.isArray(parsedReceipt.inputs)) receiptInputs = parsedReceipt.inputs as ReceiptInput[];
      } catch {
        minerReceiptValid = false;
      }
    }
  }

  const handleDecryptActiveTx = async () => {
    if (!activeTx?.mlKemCiphertext || !activeTx.memoIv || !activeTx.encryptedMemo) return;
    setDecryptError(null);
    try {
      const text = await decapsulateMemo(
        {
          mlKemCiphertextB64: activeTx.mlKemCiphertext,
          ivB64: activeTx.memoIv,
          encryptedMemoB64: activeTx.encryptedMemo,
        },
        secrets.mlKemSecretKeyB64
      );
      setDecryptedTxMemo(text);
    } catch {
      setDecryptError(
        'Esta nota fue encapsulada con la llave pública ML-KEM-768 de la contraparte; solo su llave privada puede desencapsularla.'
      );
    }
  };

  const handleSandboxSign = () => {
    const sig = signCanonicalPayload({ message: sandboxInput }, secrets.mlDsaSecretKeyB64);
    setSandboxSig(sig);
    setSandboxVerified(verifyCanonicalPayload({ message: sandboxInput }, sig, account.mlDsaPublicKey));
  };

  const handleSandboxKem = async () => {
    const enc = await encapsulateMemo(sandboxInput, account.mlKemPublicKey);
    setSandboxKemOut(enc);
    const dec = await decapsulateMemo(enc, secrets.mlKemSecretKeyB64);
    setSandboxDecrypted(dec);
  };

  return (
    <div className="space-y-6">
      <section className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <div className="bg-[#0D1117] border border-white/[0.08] rounded-xl p-6 space-y-3">
          <div className="flex items-center justify-between gap-4">
            <div>
              <h3 className="text-sm font-semibold text-[#F1F5F9]">
                Llave Pública {PQ_SPECS.mlKem768.name}
              </h3>
              <p className="text-xs text-[#94A3B8]">
                {PQ_SPECS.mlKem768.standard} · {PQ_SPECS.mlKem768.publicKeyBytes} bytes · {PQ_SPECS.mlKem768.nistLevel}
              </p>
            </div>
            <button
              type="button"
              onClick={() => void copyKey(account.mlKemPublicKey, 'kem')}
              className="px-2.5 py-1.5 bg-[#121822] border border-white/[0.08] rounded-md text-xs text-[#F1F5F9] flex items-center gap-1.5 whitespace-nowrap shrink-0"
            >
              {copiedWhich === 'kem' ? <Check className="w-3.5 h-3.5 text-[#10B981]" /> : <Copy className="w-3.5 h-3.5" />}
              <span>{copiedWhich === 'kem' ? 'Copiada' : 'Copiar'}</span>
            </button>
          </div>
          <div className="p-3 bg-[#121822] border border-white/[0.06] rounded-lg text-xs font-mono text-[#06B6D4] break-all">
            SHA-256: {kemFp}
          </div>
          <p className="text-xs font-mono text-[#64748B] break-all">
            {shortKeyPreview(account.mlKemPublicKey, 48, 24)}
          </p>
        </div>

        <div className="bg-[#0D1117] border border-white/[0.08] rounded-xl p-6 space-y-3">
          <div className="flex items-center justify-between gap-4">
            <div>
              <h3 className="text-sm font-semibold text-[#F1F5F9]">
                Llave Pública {PQ_SPECS.mlDsa65.name}
              </h3>
              <p className="text-xs text-[#94A3B8]">
                {PQ_SPECS.mlDsa65.standard} · {PQ_SPECS.mlDsa65.publicKeyBytes} bytes · {PQ_SPECS.mlDsa65.nistLevel}
              </p>
            </div>
            <button
              type="button"
              onClick={() => void copyKey(account.mlDsaPublicKey, 'dsa')}
              className="px-2.5 py-1.5 bg-[#121822] border border-white/[0.08] rounded-md text-xs text-[#F1F5F9] flex items-center gap-1.5 whitespace-nowrap shrink-0"
            >
              {copiedWhich === 'dsa' ? <Check className="w-3.5 h-3.5 text-[#10B981]" /> : <Copy className="w-3.5 h-3.5" />}
              <span>{copiedWhich === 'dsa' ? 'Copiada' : 'Copiar'}</span>
            </button>
          </div>
          <div className="p-3 bg-[#121822] border border-white/[0.06] rounded-lg text-xs font-mono text-[#10B981] break-all">
            SHA-256: {dsaFp}
          </div>
          <p className="text-xs font-mono text-[#64748B] break-all">
            {shortKeyPreview(account.mlDsaPublicKey, 48, 24)}
          </p>
        </div>
      </section>

      <section className="bg-[#0D1117] border border-white/[0.08] rounded-xl overflow-hidden">
        <div className="px-6 py-4 border-b border-white/[0.08]">
          <h3 className="text-base font-semibold text-[#F1F5F9]">
            Comparativa Bitcoin &amp; Resistencia Post-Cuántica
          </h3>
          <p className="text-xs text-[#94A3B8]">
            Qué protege cada pieza frente a un atacante con computadora cuántica.
          </p>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse text-xs">
            <thead>
              <tr className="border-b border-white/[0.06] text-[#94A3B8]">
                <th className="py-3 px-6 font-medium">Esquema criptográfico</th>
                <th className="py-3 px-4 font-medium">Rol en Q-Pay AR</th>
                <th className="py-3 px-4 font-medium text-right">Hash / Llave</th>
                <th className="py-3 px-4 font-medium text-right">Firma / Ciphertext</th>
                <th className="py-3 px-6 font-medium">Exposición frente a Shor &amp; Grover</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-white/[0.05] font-mono tabular-nums">
              <tr>
                <td className="py-3 px-6 text-[#06B6D4] font-semibold">
                  Bóveda PQ (P2WSH + 2 candados SHA-256 + CSV)
                </td>
                <td className="py-3 px-4 font-sans text-[#CBD5E1]">
                  Custodia de BTC: N llaves del usuario + secreto del usuario + secreto del Guardián
                </td>
                <td className="py-3 px-4 text-right text-[#F1F5F9]">32 B (SHA-256)</td>
                <td className="py-3 px-4 text-right text-[#F1F5F9]">{account.defaultMultisigN} firmas + 2 secretos</td>
                <td className="py-3 px-6 font-sans text-[#10B981]">
                  En reposo: no se gasta sin los secretos aunque se rompan las llaves. En tránsito: depende del pool privado.
                </td>
              </tr>
              <tr>
                <td className="py-3 px-6 text-[#F1F5F9] font-semibold">ML-KEM-768 (FIPS 203)</td>
                <td className="py-3 px-4 font-sans text-[#CBD5E1]">
                  Sobres al Guardián, túnel al pool y notas P2P
                </td>
                <td className="py-3 px-4 text-right text-[#F1F5F9]">1.184 B</td>
                <td className="py-3 px-4 text-right text-[#F1F5F9]">1.088 B</td>
                <td className="py-3 px-6 font-sans text-[#10B981]">Resistente (Retículos MLWE)</td>
              </tr>
              <tr>
                <td className="py-3 px-6 text-[#F1F5F9] font-semibold">ML-DSA-65 (FIPS 204)</td>
                <td className="py-3 px-4 font-sans text-[#CBD5E1]">
                  Autorización de cada acción (con nonce de un solo uso)
                </td>
                <td className="py-3 px-4 text-right text-[#F1F5F9]">1.952 B</td>
                <td className="py-3 px-4 text-right text-[#F1F5F9]">3.309 B</td>
                <td className="py-3 px-6 font-sans text-[#10B981]">Resistente (Retículos MLWE/MSIS)</td>
              </tr>
              <tr className="text-[#CBD5E1]">
                <td className="py-3 px-6">SegWit P2WPKH virgen (bc1q...)</td>
                <td className="py-3 px-4 font-sans">Wallets simples sin script distribuido</td>
                <td className="py-3 px-4 text-right">20 B (HASH160)</td>
                <td className="py-3 px-4 text-right">1 firma</td>
                <td className="py-3 px-6 font-sans text-[#F59E0B]">
                  Precaución: si la llave pública se filtra, Shor la rompe
                </td>
              </tr>
              <tr className="text-[#94A3B8]">
                <td className="py-3 px-6">Taproot P2TR (bc1p...) / reutilizada</td>
                <td className="py-3 px-4 font-sans">Expone la llave Schnorr directamente en el UTXO</td>
                <td className="py-3 px-4 text-right">32 B (x-only)</td>
                <td className="py-3 px-4 text-right">64 B</td>
                <td className="py-3 px-6 font-sans text-[#EF4444]">
                  Crítico: vulnerable al algoritmo de Shor incluso en reposo
                </td>
              </tr>
            </tbody>
          </table>
        </div>
      </section>

      <section className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-start">
        <div className="lg:col-span-7 bg-[#0D1117] border border-white/[0.08] rounded-xl p-6 space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div>
              <h3 className="text-base font-semibold text-[#F1F5F9]">
                Auditoría de la operación y del hex SegWit
              </h3>
              <p className="text-xs text-[#94A3B8]">
                Verificá la firma ML-DSA-65, el recibo del pool y la transacción final.
              </p>
            </div>
            {activeTx && (
              <select
                value={activeTx.id}
                onChange={(e) => {
                  const found = ledger.find((l) => l.id === e.target.value);
                  if (found) onSelectTx(found);
                }}
                className="px-3 py-1.5 bg-[#121822] border border-white/[0.08] rounded-lg text-xs font-mono text-[#F1F5F9] max-w-xs"
              >
                {ledger.map((item) => (
                  <option key={item.id} value={item.id}>
                    {txTypeLabel(item.txType, item.senderId === account.id)} · {formatShortDate(item.createdAt)}
                  </option>
                ))}
              </select>
            )}
          </div>

          {activeTx ? (
            <div className="space-y-4">
              <div className="flex flex-wrap items-center justify-between gap-3 p-3.5 bg-[#121822] border border-white/[0.06] rounded-lg">
                <div className="flex items-center gap-2 text-xs font-medium">
                  {txPayloadValid ? (
                    <>
                      <ShieldCheck className="w-4 h-4 text-[#10B981]" />
                      <span className="text-[#10B981]">Firma ML-DSA-65 matemáticamente válida</span>
                    </>
                  ) : (
                    <>
                      <ShieldAlert className="w-4 h-4 text-[#EF4444]" />
                      <span className="text-[#EF4444]">
                        Firma rechazada: el payload fue alterado respecto a la firma
                      </span>
                    </>
                  )}
                </div>
                <button
                  type="button"
                  onClick={() => setTamperMode((v) => !v)}
                  className={`px-3 py-1.5 rounded-md text-xs font-medium border transition-colors whitespace-nowrap ${
                    tamperMode
                      ? 'bg-[#EF4444]/15 border-[#EF4444]/40 text-[#FCA5A5]'
                      : 'bg-[#080A0F] border-white/[0.1] text-[#F1F5F9]'
                  }`}
                >
                  {tamperMode ? 'Restaurar payload original' : 'Simular alteración (+100k)'}
                </button>
              </div>

              {(activeTx.btcTxid || activeTx.broadcastMode || activeTx.coSignedByGuardian) && (
                <div className="grid grid-cols-1 sm:grid-cols-3 gap-3 text-xs">
                  <div className="p-3 bg-[#121822] border border-white/[0.06] rounded-lg">
                    <span className="text-[#94A3B8] block mb-1">Bitcoin TXID</span>
                    <span className="font-mono text-[#06B6D4] break-all">
                      {activeTx.btcTxid ? shortKeyPreview(activeTx.btcTxid, 14, 10) : 'Off-chain / L2'}
                    </span>
                  </div>
                  <div className="p-3 bg-[#121822] border border-white/[0.06] rounded-lg">
                    <span className="text-[#94A3B8] block mb-1">Canal de propagación</span>
                    <span
                      className={
                        activeTx.broadcastMode === 'private_pool'
                          ? 'text-[#10B981] font-medium'
                          : 'text-[#F59E0B] font-medium'
                      }
                    >
                      {activeTx.broadcastMode === 'private_pool'
                        ? 'Pool minero privado'
                        : 'Canal interno / demo'}
                    </span>
                  </div>
                  <div className="p-3 bg-[#121822] border border-white/[0.06] rounded-lg">
                    <span className="text-[#94A3B8] block mb-1">Co-firma distribuida</span>
                    <span
                      className={
                        activeTx.coSignedByGuardian
                          ? 'text-[#10B981] font-medium'
                          : 'text-[#94A3B8]'
                      }
                    >
                      {activeTx.coSignedByGuardian
                        ? 'Secreto del Guardián liberado'
                        : 'Sin Guardián'}
                    </span>
                  </div>
                </div>
              )}

              {activeTx.minerTunnelCiphertext && (
                <div className="p-3.5 bg-[#121822] border border-[#10B981]/30 rounded-lg space-y-2.5 text-xs">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="flex items-center gap-2 font-medium">
                      {minerReceiptValid ? (
                        <>
                          <ShieldCheck className="w-4 h-4 text-[#10B981] shrink-0" />
                          <span className="text-[#10B981]">
                            Túnel Cifrado ML-KEM-768 → {activeTx.minerPoolAlias || 'minero.privado.ar'} · Acuse ML-DSA-65 válido
                          </span>
                        </>
                      ) : (
                        <>
                          <ShieldAlert className="w-4 h-4 text-[#EF4444] shrink-0" />
                          <span className="text-[#EF4444]">Recibo del minero inválido</span>
                        </>
                      )}
                    </div>
                    <div className="flex items-center gap-2">
                      <button
                        type="button"
                        onClick={() => void copyKey(activeTx.minerTunnelCiphertext || '', 'minerkem')}
                        className="text-xs text-[#06B6D4] hover:underline flex items-center gap-1"
                      >
                        {copiedWhich === 'minerkem' ? <Check className="w-3 h-3" /> : <Copy className="w-3 h-3" />}
                        <span>{copiedWhich === 'minerkem' ? 'Copiado' : 'Copiar KEM'}</span>
                      </button>
                      <button
                        type="button"
                        onClick={() => setShowMinerTunnel((v) => !v)}
                        className="text-xs text-[#CBD5E1] hover:text-[#F1F5F9] flex items-center gap-1"
                      >
                        {showMinerTunnel ? <ChevronUp className="w-3.5 h-3.5" /> : <ChevronDown className="w-3.5 h-3.5" />}
                        <span>{showMinerTunnel ? 'Ocultar túnel' : 'Inspeccionar túnel'}</span>
                      </button>
                    </div>
                  </div>
                  <p className="text-[#94A3B8]">
                    La transacción viajó cifrada al pool (ML-KEM-768 + AES-256-GCM) y el pool la validó de forma independiente antes de incluirla. Simulación: en producción es un pool real.
                  </p>
                  <p className="font-mono text-[#64748B] break-all">
                    KEM Ciphertext: {shortKeyPreview(activeTx.minerTunnelCiphertext, 44, 20)}
                  </p>
                  {receiptInputs.length > 0 && (
                    <div className="space-y-2 pt-1">
                      {receiptInputs.map((iv) => (
                        <div
                          key={iv.inputIndex}
                          className="p-2.5 bg-[#080A0F] border border-white/[0.06] rounded-md font-mono text-[11px] space-y-1"
                        >
                          <div className="flex items-center justify-between text-[#F1F5F9]">
                            <span>
                              Entrada #{iv.inputIndex} ·{' '}
                              {iv.kind === 'vault'
                                ? `Bóveda ${iv.multisigN} llaves · ${iv.path === 'guardian' ? 'rama Guardián' : 'rama rescate CSV'}`
                                : 'Taproot (barrido)'}
                            </span>
                            <span className="text-[#10B981] tabular-nums">
                              Firmas {iv.sigsVerified}/{iv.sigsRequired}
                            </span>
                          </div>
                          {iv.kind === 'vault' && (
                            <div className="text-[#94A3B8]">
                              SHA256(script) = dirección: {iv.scriptHashMatched ? 'sí' : 'no'} · Candado usuario:{' '}
                              {iv.userHashlock ? 'ok' : 'falla'} ·{' '}
                              {iv.path === 'guardian'
                                ? `Candado Guardián: ${iv.guardianHashlock ? 'ok' : 'falla'}`
                                : `CSV cumplido: ${iv.csvSatisfied ? 'sí' : 'no'}`}
                            </div>
                          )}
                          <div className="text-[#64748B]">Sighash: {iv.sighashHex.slice(0, 24)}…</div>
                        </div>
                      ))}
                    </div>
                  )}
                  {showMinerTunnel && (
                    <div className="space-y-2 pt-1">
                      {activeTx.minerTunnelEncryptedTx && (
                        <div className="p-2.5 bg-[#080A0F] border border-white/[0.06] rounded-md font-mono text-[#94A3B8] break-all">
                          Tx Cifrada AES-256-GCM: {shortKeyPreview(activeTx.minerTunnelEncryptedTx, 60, 24)}
                        </div>
                      )}
                      {minerReceiptDisplay && (
                        <pre className="p-2.5 bg-[#080A0F] border border-white/[0.06] rounded-md font-mono text-[#CBD5E1] overflow-x-auto">
                          {minerReceiptDisplay}
                        </pre>
                      )}
                    </div>
                  )}
                </div>
              )}

              {activeTx.btcRawHex && (
                <div className="p-3 bg-[#121822] border border-white/[0.06] rounded-lg space-y-2">
                  <div className="flex items-center justify-between gap-2">
                    <span className="text-xs text-[#94A3B8]">
                      Transacción SegWit finalizada (Hex · {Math.floor(activeTx.btcRawHex.length / 2)} bytes)
                    </span>
                    <div className="flex items-center gap-2">
                      <button
                        type="button"
                        onClick={() => void copyKey(activeTx.btcRawHex || '', 'rawhex')}
                        className="text-xs text-[#06B6D4] hover:underline flex items-center gap-1"
                      >
                        {copiedWhich === 'rawhex' ? <Check className="w-3 h-3" /> : <Copy className="w-3 h-3" />}
                        <span>{copiedWhich === 'rawhex' ? 'Copiado' : 'Copiar hex'}</span>
                      </button>
                      <button
                        type="button"
                        onClick={() => setShowRawHex((v) => !v)}
                        className="text-xs text-[#CBD5E1] hover:text-[#F1F5F9] flex items-center gap-1"
                      >
                        {showRawHex ? <ChevronUp className="w-3.5 h-3.5" /> : <ChevronDown className="w-3.5 h-3.5" />}
                        <span>{showRawHex ? 'Colapsar' : 'Ver hex'}</span>
                      </button>
                    </div>
                  </div>
                  <p className="font-mono text-xs text-[#94A3B8] break-all">
                    {showRawHex ? activeTx.btcRawHex : shortKeyPreview(activeTx.btcRawHex, 64, 32)}
                  </p>
                </div>
              )}

              <div>
                <span className="block text-xs text-[#94A3B8] mb-1">Payload canónico firmado</span>
                <pre className="p-3.5 bg-[#080A0F] border border-white/[0.06] rounded-lg text-xs font-mono text-[#CBD5E1] overflow-x-auto">
                  {inspectedPayloadDisplay}
                </pre>
              </div>

              <div>
                <span className="block text-xs text-[#94A3B8] mb-1">
                  Firma ML-DSA-65 (Base64 · 3.309 bytes reales)
                </span>
                <p className="p-3 bg-[#080A0F] border border-white/[0.06] rounded-lg text-xs font-mono text-[#64748B] break-all">
                  {shortKeyPreview(activeTx.mlDsaSignature, 80, 32)}
                </p>
              </div>

              {activeTx.mlKemCiphertext && (
                <div className="pt-2 border-t border-white/[0.06] space-y-2">
                  <div className="flex items-center justify-between">
                    <span className="text-xs text-[#94A3B8]">
                      Sobre ML-KEM-768 adjunto (1.088 bytes)
                    </span>
                    <button
                      type="button"
                      onClick={() => void handleDecryptActiveTx()}
                      className="text-xs font-medium text-[#06B6D4] hover:underline flex items-center gap-1"
                    >
                      <LockOpen className="w-3.5 h-3.5" />
                      <span>Desencapsular nota</span>
                    </button>
                  </div>
                  {decryptedTxMemo && (
                    <div className="p-3 bg-[#10B981]/10 border border-[#10B981]/30 rounded-lg text-xs text-[#A7F3D0]">
                      Texto descifrado: {decryptedTxMemo}
                    </div>
                  )}
                  {decryptError && (
                    <div className="p-3 bg-[#F59E0B]/10 border border-[#F59E0B]/30 rounded-lg text-xs text-[#FDE68A]">
                      {decryptError}
                    </div>
                  )}
                </div>
              )}
            </div>
          ) : (
            <p className="text-xs text-[#94A3B8]">No hay operaciones registradas para auditar.</p>
          )}
        </div>

        <div className="lg:col-span-5 bg-[#0D1117] border border-white/[0.08] rounded-xl p-6 space-y-4">
          <h3 className="text-base font-semibold text-[#F1F5F9]">Laboratorio interactivo FIPS 203/204</h3>
          <p className="text-xs text-[#94A3B8]">
            Ejecutá operaciones reales en tu navegador con tus llaves de sesión.
          </p>

          <div>
            <label className="block text-xs font-medium text-[#94A3B8] mb-1.5">
              Mensaje de prueba
            </label>
            <textarea
              rows={2}
              value={sandboxInput}
              onChange={(e) => setSandboxInput(e.target.value)}
              className="w-full px-3.5 py-2 bg-[#121822] border border-white/[0.08] rounded-lg text-xs font-mono text-[#F1F5F9] focus:outline-none focus:border-[#06B6D4]"
            />
          </div>

          <div className="grid grid-cols-2 gap-3">
            <button
              type="button"
              onClick={handleSandboxSign}
              className="px-3 py-2 bg-[#06B6D4] hover:bg-[#0891B2] text-[#080A0F] font-semibold text-xs rounded-lg transition-colors whitespace-nowrap"
            >
              Firmar con ML-DSA-65
            </button>
            <button
              type="button"
              onClick={() => void handleSandboxKem()}
              className="px-3 py-2 bg-[#121822] hover:bg-[#1A2230] border border-white/[0.1] text-[#F1F5F9] font-medium text-xs rounded-lg transition-colors whitespace-nowrap"
            >
              Encapsular ML-KEM-768
            </button>
          </div>

          {sandboxSig && (
            <div className="p-3 bg-[#121822] border border-white/[0.06] rounded-lg space-y-1.5 text-xs">
              <div className="flex items-center justify-between">
                <span className="text-[#94A3B8]">Verificación ML-DSA-65</span>
                <span className={sandboxVerified ? 'text-[#10B981] font-medium' : 'text-[#EF4444]'}>
                  {sandboxVerified ? 'Válida' : 'Inválida'}
                </span>
              </div>
              <p className="font-mono text-[#64748B] break-all">
                {shortKeyPreview(sandboxSig, 36, 18)}
              </p>
            </div>
          )}

          {sandboxKemOut && (
            <div className="p-3 bg-[#121822] border border-white/[0.06] rounded-lg space-y-1.5 text-xs">
              <div className="flex items-center gap-1.5 text-[#06B6D4] font-medium">
                <Lock className="w-3.5 h-3.5" />
                <span>Encapsulado + AES-256-GCM completado</span>
              </div>
              <p className="font-mono text-[#64748B] break-all">
                Ciphertext KEM: {shortKeyPreview(sandboxKemOut.mlKemCiphertextB64, 32, 16)}
              </p>
              <p className="text-[#10B981]">Descifrado local: {sandboxDecrypted}</p>
            </div>
          )}
        </div>
      </section>
    </div>
  );
};
