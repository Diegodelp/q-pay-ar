import React, { useCallback, useEffect, useState } from 'react';
import { Activity, AlertTriangle, Bird, FileSignature, RotateCcw, ShieldCheck, Zap } from 'lucide-react';
import { formatSats, shortKeyPreview } from '../lib/format';
import {
  armPersonalCanary,
  fetchSeismograph,
  presignExposedSweep,
  rearmLadderCanary,
  setAutoPolicy,
  simulateCanaryTrip,
} from '../lib/vaultClient';
import { Canary, CryptoWorkspace, SeismicLevel, SeismographState, UnlockedVaultSecrets } from '../types/wallet';

interface SeismographViewProps {
  workspace: CryptoWorkspace;
  secrets: UnlockedVaultSecrets;
  token: string;
  onRefresh: () => Promise<void>;
  onNotify: (msg: string, tone?: 'success' | 'error') => void;
}

const LEVELS: Array<{ level: SeismicLevel; label: string; color: string; hint: string }> = [
  { level: 0, label: 'Calma', color: '#10B981', hint: 'Ningún canario se movió.' },
  { level: 1, label: 'Temblor', color: '#F59E0B', hint: 'Cayó un peldaño < 160 bits: un actor clásico enorme podría haberlo hecho.' },
  { level: 2, label: 'Sismo', color: '#F97316', hint: 'Cayó un peldaño de 160–199 bits: fuera del alcance clásico práctico.' },
  { level: 3, label: 'Terremoto', color: '#EF4444', hint: 'Cayó un peldaño ≥ 200 bits o tu canario personal.' },
];

const MODE_LABEL = { WARNING: 'Alerta (solo movimientos propios)', QUANTUM_ALERT: 'Crisis (congelar ocultos)' } as const;

function classicalCost(bits: number) {
  return `2^${Math.round(bits / 2)}`;
}

export const SeismographView: React.FC<SeismographViewProps> = ({ workspace, secrets, token, onRefresh, onNotify }) => {
  const { account, utxos, rates } = workspace;
  const [state, setState] = useState<SeismographState | null>(null);
  const [busy, setBusy] = useState<string | null>(null);
  const [threshold, setThreshold] = useState<1 | 2 | 3>(2);
  const [targetMode, setTargetMode] = useState<'WARNING' | 'QUANTUM_ALERT'>('QUANTUM_ALERT');

  const load = useCallback(async () => {
    try {
      const s = await fetchSeismograph(token);
      setState(s);
      if (s.policy) {
        setThreshold(s.policy.threshold);
        setTargetMode(s.policy.targetMode);
      }
    } catch (err) {
      onNotify(err instanceof Error ? err.message : 'No se pudo leer el sismógrafo.', 'error');
    }
  }, [token, onNotify]);

  useEffect(() => {
    void load();
  }, [load]);

  const run = async (key: string, fn: () => Promise<string | void>) => {
    setBusy(key);
    try {
      const msg = await fn();
      await Promise.all([load(), onRefresh()]);
      if (msg) onNotify(msg);
    } catch (err) {
      onNotify(err instanceof Error ? err.message : 'Error en el sismógrafo.', 'error');
    } finally {
      setBusy(null);
    }
  };

  const exposed = utxos.filter((u) => u.status === 'virgin' && u.scriptType === 'p2tr_exposed');

  const handleSimulate = (c: Canary) =>
    run(`trip:${c.id}`, async () => {
      const r = await simulateCanaryTrip(token, c.id);
      const parts = [`Nivel ${LEVELS[r.level as SeismicLevel].label}.`];
      if (r.myResponse) {
        if (r.myResponse.modeAfter !== r.myResponse.modeBefore) parts.push(`Tu cuenta pasó a ${r.myResponse.modeAfter}.`);
        if (r.myResponse.sweepTxid) parts.push('Se emitió tu barrido presignado.');
      } else {
        parts.push('Tu política no se activó.');
      }
      if (c.kind === 'ladder') parts.push(`Cuentas afectadas: ${r.triggeredAccounts}.`);
      return parts.join(' ');
    });

  const level = state?.level ?? 0;
  const meta = LEVELS[level];

  return (
    <div className="space-y-6">
      {/* Nivel */}
      <section className="bg-[#0D1117] border border-white/[0.08] rounded-xl p-6 space-y-5">
        <div className="flex flex-col md:flex-row md:items-start md:justify-between gap-4">
          <div className="space-y-1.5 max-w-2xl">
            <div className="flex items-center gap-2">
              <Activity className="w-4 h-4 text-[#06B6D4]" />
              <h2 className="text-base font-semibold text-[#F1F5F9]">Sismógrafo cuántico</h2>
            </div>
            <p className="text-xs text-[#94A3B8] leading-relaxed">
              Canarios on-chain con llaves deliberadamente débiles. Si alguien los mueve, el Guardián aplica la política que
              firmaste de antemano: endurece tu modo y emite el barrido de tus UTXOs expuestos. Nunca relaja el modo por su cuenta.
            </p>
          </div>
          <div className="flex items-center gap-3 shrink-0">
            <span className="w-3 h-3 rounded-full" style={{ background: meta.color }} aria-hidden="true" />
            <div>
              <div className="text-lg font-bold" style={{ color: meta.color }}>
                Nivel {level} · {meta.label}
              </div>
              <div className="text-[11px] text-[#64748B]">Modo actual: {account.securityMode}</div>
            </div>
          </div>
        </div>
        <div className="grid grid-cols-4 gap-1.5" role="img" aria-label={`Nivel ${level} de 3`}>
          {LEVELS.map((l) => (
            <div key={l.level} className="space-y-1">
              <div className="h-2 rounded-full" style={{ background: l.level <= level ? l.color : '#1E293B' }} />
              <div className="text-[11px] text-[#94A3B8]">{l.label}</div>
            </div>
          ))}
        </div>
        <p className="text-xs text-[#94A3B8]">{meta.hint}</p>
        {state?.personalTripped && (
          <div className="p-3.5 bg-[#EF4444]/15 border border-[#EF4444]/40 rounded-lg text-xs text-[#FCA5A5] flex items-start gap-2">
            <AlertTriangle className="w-4 h-4 shrink-0 mt-0.5" />
            <span>
              Tu canario personal se movió sin tu firma. Asumí que tu semilla está comprometida: tus UTXOs ocultos siguen
              necesitando al Guardián, pero quien tenga la semilla podría usar el rescate CSV cuando venza. Mové tus fondos a una
              bóveda con semilla nueva y después re-armá el canario.
            </span>
          </div>
        )}
      </section>

      <section className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-start">
        {/* Respuesta automática */}
        <div className="lg:col-span-6 bg-[#0D1117] border border-white/[0.08] rounded-xl p-6 space-y-5">
          <div className="flex items-center gap-2">
            <FileSignature className="w-4 h-4 text-[#06B6D4]" />
            <h3 className="text-base font-semibold text-[#F1F5F9]">Respuesta automática</h3>
          </div>

          <div className="space-y-3">
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
              <label className="text-xs text-[#94A3B8] space-y-1.5">
                <span className="block">Actuar desde el nivel</span>
                <select
                  value={threshold}
                  onChange={(e) => setThreshold(Number(e.target.value) as 1 | 2 | 3)}
                  className="w-full px-3 py-2 bg-[#121822] border border-white/[0.08] rounded-lg text-xs text-[#F1F5F9]"
                >
                  <option value={1}>1 · Temblor</option>
                  <option value={2}>2 · Sismo</option>
                  <option value={3}>3 · Terremoto</option>
                </select>
              </label>
              <label className="text-xs text-[#94A3B8] space-y-1.5">
                <span className="block">Pasar a</span>
                <select
                  value={targetMode}
                  onChange={(e) => setTargetMode(e.target.value as 'WARNING' | 'QUANTUM_ALERT')}
                  className="w-full px-3 py-2 bg-[#121822] border border-white/[0.08] rounded-lg text-xs text-[#F1F5F9]"
                >
                  <option value="WARNING">{MODE_LABEL.WARNING}</option>
                  <option value="QUANTUM_ALERT">{MODE_LABEL.QUANTUM_ALERT}</option>
                </select>
              </label>
            </div>
            <div className="flex flex-wrap items-center gap-2">
              <button
                type="button"
                disabled={Boolean(busy)}
                onClick={() =>
                  void run('policy', async () => {
                    await setAutoPolicy(token, secrets, account, { threshold, targetMode });
                    return 'Política firmada con ML-DSA-65 y guardada en el Guardián.';
                  })
                }
                className="px-3.5 py-2 bg-[#06B6D4] hover:bg-[#0891B2] rounded-lg text-xs font-semibold text-[#080A0F]"
              >
                {busy === 'policy' ? 'Firmando…' : state?.policy ? 'Actualizar política' : 'Firmar política'}
              </button>
              {state?.policy && (
                <button
                  type="button"
                  disabled={Boolean(busy)}
                  onClick={() =>
                    void run('clear', async () => {
                      await setAutoPolicy(token, secrets, account, null);
                      return 'Política eliminada.';
                    })
                  }
                  className="px-3.5 py-2 bg-[#121822] border border-white/[0.08] rounded-lg text-xs text-[#94A3B8]"
                >
                  Quitar
                </button>
              )}
            </div>
            <p className="text-[11px] text-[#64748B]">
              {state?.policy
                ? `Vigente: desde nivel ${state.policy.threshold} → ${MODE_LABEL[state.policy.targetMode]}.`
                : 'Sin política: el sismógrafo solo avisa, no actúa.'}
            </p>
          </div>

          <div className="pt-4 border-t border-white/[0.06] space-y-3">
            <span className="text-xs font-medium text-[#F1F5F9] block">Barrido presignado de UTXOs expuestos</span>
            <p className="text-xs text-[#94A3B8] leading-relaxed">
              Los UTXOs ocultos no necesitan moverse: en reposo ya están a salvo. Los expuestos (Taproot o reutilizados) sí. Firmás
              ahora su barrido a una dirección nueva de tu bóveda; el Guardián lo guarda y solo lo emite si la política se activa.
            </p>
            <div className="text-xs font-mono text-[#94A3B8] space-y-1">
              <div>
                Estado:{' '}
                {state?.sweep ? (
                  <span className={state.sweep.status === 'held' ? 'text-[#10B981]' : state.sweep.status === 'broadcast' ? 'text-[#06B6D4]' : 'text-[#F59E0B]'}>
                    {state.sweep.status === 'held'
                      ? `guardado (${state.sweep.inputCount} UTXO)`
                      : state.sweep.status === 'broadcast'
                        ? `emitido ${shortKeyPreview(state.sweep.txid, 8, 6)}`
                        : 'vencido (alguna entrada ya se gastó)'}
                  </span>
                ) : (
                  <span className="text-[#64748B]">ninguno</span>
                )}
              </div>
              <div>
                Expuestos sin cubrir:{' '}
                <span className={state && state.exposedUncovered > 0 ? 'text-[#F59E0B]' : 'text-[#10B981]'}>{state?.exposedUncovered ?? 0}</span>
              </div>
            </div>
            <button
              type="button"
              disabled={Boolean(busy) || exposed.length === 0}
              onClick={() =>
                void run('presign', async () => {
                  const r = await presignExposedSweep({ token, secrets, account, exposed, feeRate: rates.feeRateSatVb });
                  return r.broadcastNow
                    ? 'La alarma ya estaba activa: el barrido se emitió de inmediato.'
                    : `Barrido de ${r.inputCount} UTXO firmado (fee ${formatSats(r.feeSats)}) y guardado en el Guardián.`;
                })
              }
              className="px-3.5 py-2 bg-[#121822] hover:bg-[#1A2230] border border-white/[0.1] rounded-lg text-xs font-medium text-[#F1F5F9] disabled:opacity-50"
            >
              {busy === 'presign' ? 'Firmando…' : exposed.length === 0 ? 'No hay UTXOs expuestos' : `Presignar barrido (${exposed.length})`}
            </button>
          </div>
        </div>

        {/* Canario personal */}
        <div className="lg:col-span-6 bg-[#0D1117] border border-white/[0.08] rounded-xl p-6 space-y-4">
          <div className="flex items-center gap-2">
            <Bird className="w-4 h-4 text-[#F59E0B]" />
            <h3 className="text-base font-semibold text-[#F1F5F9]">Canario personal</h3>
          </div>
          <p className="text-xs text-[#94A3B8] leading-relaxed">
            Un UTXO cebo de {formatSats(10_000)} en una dirección Taproot de tu semilla (rama m/86'/0'/1'). Nadie más que vos debería
            poder moverlo: si se mueve sin tu firma, tu cuenta pasa a nivel 3.
          </p>
          {state?.personal.length ? (
            state.personal.map((c) => (
              <div key={c.id} className="p-3.5 bg-[#121822] border border-white/[0.06] rounded-lg space-y-2 text-xs">
                <div className="flex items-center justify-between gap-2">
                  <span className="font-mono text-[#F1F5F9]">{shortKeyPreview(c.address, 12, 8)}</span>
                  <span className={c.status === 'armed' ? 'text-[#10B981]' : 'text-[#EF4444] font-semibold'}>
                    {c.status === 'armed' ? 'Armado' : 'Disparado'}
                  </span>
                </div>
                <div className="text-[#64748B]">Índice #{c.derivationIndex}</div>
                <div className="flex flex-wrap gap-2 pt-1">
                  {c.status === 'armed' && (
                    <button
                      type="button"
                      disabled={Boolean(busy)}
                      onClick={() => void handleSimulate(c)}
                      className="px-2.5 py-1.5 bg-[#EF4444]/15 border border-[#EF4444]/40 rounded-md text-[11px] text-[#FCA5A5] inline-flex items-center gap-1.5"
                    >
                      <Zap className="w-3.5 h-3.5" />
                      <span>{busy === `trip:${c.id}` ? 'Simulando…' : 'Simular robo (demo)'}</span>
                    </button>
                  )}
                  <button
                    type="button"
                    disabled={Boolean(busy)}
                    onClick={() =>
                      void run('arm', async () => {
                        await armPersonalCanary(token, secrets, account, state);
                        return 'Canario re-armado con una llave nueva.';
                      })
                    }
                    className="px-2.5 py-1.5 bg-[#121822] border border-white/[0.1] rounded-md text-[11px] text-[#F1F5F9] inline-flex items-center gap-1.5"
                  >
                    <RotateCcw className="w-3.5 h-3.5" />
                    <span>Re-armar</span>
                  </button>
                </div>
              </div>
            ))
          ) : (
            <button
              type="button"
              disabled={Boolean(busy) || !state}
              onClick={() =>
                void run('arm', async () => {
                  await armPersonalCanary(token, secrets, account, state!);
                  return 'Canario personal armado.';
                })
              }
              className="px-3.5 py-2 bg-[#F59E0B] hover:bg-[#D97706] rounded-lg text-xs font-semibold text-[#080A0F]"
            >
              {busy === 'arm' ? 'Armando…' : 'Armar canario personal'}
            </button>
          )}
        </div>
      </section>

      {/* Escalera global */}
      <section className="bg-[#0D1117] border border-white/[0.08] rounded-xl overflow-hidden">
        <div className="px-6 py-4 border-b border-white/[0.08] space-y-1">
          <h3 className="text-base font-semibold text-[#F1F5F9]">Escalera de canarios (global)</h3>
          <p className="text-xs text-[#94A3B8] leading-relaxed">
            Cada peldaño es un UTXO Taproot cuya llave privada está, a propósito, en [1, 2^k). El costo clásico es ≈ 2^(k/2); una
            variante de Shor para logaritmos cortos necesita menos qubits cuanto menor es k. Por eso los peldaños altos caerían
            antes que una llave completa y sirven de alerta temprana. En la demo, cualquier usuario puede simular el disparo.
          </p>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse text-xs">
            <thead>
              <tr className="border-b border-white/[0.06] text-[#94A3B8]">
                <th className="py-3 px-6 font-medium">Peldaño</th>
                <th className="py-3 px-4 font-medium">Costo clásico</th>
                <th className="py-3 px-4 font-medium">Nivel si cae</th>
                <th className="py-3 px-4 font-medium">Dirección</th>
                <th className="py-3 px-4 font-medium">Estado</th>
                <th className="py-3 px-6 font-medium text-right">Demo</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-white/[0.05]">
              {state?.ladder.map((c) => (
                <tr key={c.id} className="hover:bg-[#121822]/70">
                  <td className="py-3 px-6 font-mono text-[#F1F5F9] tabular-nums">{c.rungBits} bits</td>
                  <td className="py-3 px-4 font-mono text-[#94A3B8]">{classicalCost(c.rungBits ?? 256)}</td>
                  <td className="py-3 px-4">
                    <span style={{ color: LEVELS[c.impliedLevel].color }}>
                      {c.impliedLevel} · {LEVELS[c.impliedLevel].label}
                    </span>
                  </td>
                  <td className="py-3 px-4 font-mono text-[#94A3B8]">{shortKeyPreview(c.address, 10, 6)}</td>
                  <td className="py-3 px-4">
                    {c.status === 'armed' ? (
                      <span className="text-[#10B981] inline-flex items-center gap-1.5">
                        <ShieldCheck className="w-3.5 h-3.5" /> Quieto
                      </span>
                    ) : (
                      <span className="text-[#EF4444] font-semibold">Se movió</span>
                    )}
                  </td>
                  <td className="py-3 px-6 text-right">
                    {c.status === 'armed' ? (
                      <button
                        type="button"
                        disabled={Boolean(busy)}
                        onClick={() => void handleSimulate(c)}
                        className="px-2.5 py-1.5 bg-[#121822] border border-white/[0.1] rounded-md text-[11px] text-[#F1F5F9]"
                      >
                        {busy === `trip:${c.id}` ? 'Simulando…' : 'Simular movimiento'}
                      </button>
                    ) : (
                      <button
                        type="button"
                        disabled={Boolean(busy)}
                        onClick={() =>
                          void run(`rearm:${c.id}`, async () => {
                            await rearmLadderCanary(token, c.id);
                            return `Peldaño de ${c.rungBits} bits re-armado con una llave nueva.`;
                          })
                        }
                        className="px-2.5 py-1.5 bg-[#121822] border border-white/[0.1] rounded-md text-[11px] text-[#94A3B8]"
                      >
                        Re-armar
                      </button>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>

      {/* Eventos */}
      <section className="bg-[#0D1117] border border-white/[0.08] rounded-xl p-6 space-y-3">
        <h3 className="text-base font-semibold text-[#F1F5F9]">Registro sísmico</h3>
        {state?.events.length ? (
          <ul className="space-y-2">
            {state.events.map((e) => (
              <li key={e.id} className="flex items-start gap-3 text-xs">
                <span className="mt-1 w-2 h-2 rounded-full shrink-0" style={{ background: LEVELS[e.level].color }} aria-hidden="true" />
                <div>
                  <div className="text-[#F1F5F9]">{e.detail}</div>
                  <div className="text-[11px] text-[#64748B]">
                    {new Date(e.createdAt).toLocaleString('es-AR')} · nivel {e.level} · {e.personal ? 'personal' : 'global'}
                  </div>
                </div>
              </li>
            ))}
          </ul>
        ) : (
          <p className="text-xs text-[#64748B]">Sin eventos.</p>
        )}
      </section>
    </div>
  );
};
