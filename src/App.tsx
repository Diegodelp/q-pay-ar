import { useCallback, useEffect, useState } from 'react';
import {
  ArrowLeftRight,
  Eye,
  EyeOff,
  KeyRound,
  LayoutDashboard,
  LogOut,
  Activity,
  Menu,
  RefreshCw,
  Send,
  ShieldCheck,
  X,
} from 'lucide-react';
import { AuthVaultGate } from './components/AuthVaultGate';
import { InspectorView } from './components/InspectorView';
import { OverviewView } from './components/OverviewView';
import { SeismographView } from './components/SeismographView';
import { SwapView } from './components/SwapView';
import { TransferQrView } from './components/TransferQrView';
import { UtxoVaultView } from './components/UtxoVaultView';
import { apiRequest } from './lib/api';
import { clearVaultKeyCache } from './lib/pqVault';
import { clearVaultClientCache, topUpAddresses } from './lib/vaultClient';
import {
  Account,
  CryptoWorkspace,
  LedgerEntry,
  TabId,
  UnlockedVaultSecrets,
} from './types/wallet';

const NAV_ITEMS: Array<{ id: TabId; label: string; icon: typeof LayoutDashboard }> = [
  { id: 'overview', label: 'Resumen', icon: LayoutDashboard },
  { id: 'transfer', label: 'Enviar y QR', icon: Send },
  { id: 'utxo', label: 'Bóveda y rescate', icon: RefreshCw },
  { id: 'seismo', label: 'Sismógrafo', icon: Activity },
  { id: 'swap', label: 'Swap LN/USDC (demo)', icon: ArrowLeftRight },
  { id: 'inspector', label: 'Inspector PQ', icon: KeyRound },
];

export default function App() {
  const [token, setToken] = useState<string | null>(null);
  const [secrets, setSecrets] = useState<UnlockedVaultSecrets | null>(null);
  const [workspace, setWorkspace] = useState<CryptoWorkspace | null>(null);
  const [activeTab, setActiveTab] = useState<TabId>('overview');
  const [hideBalances, setHideBalances] = useState(false);
  const [selectedTx, setSelectedTx] = useState<LedgerEntry | null>(null);
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);
  const [loadingWorkspace, setLoadingWorkspace] = useState(false);
  const [toast, setToast] = useState<{ message: string; tone: 'success' | 'error' } | null>(null);

  const notify = useCallback((message: string, tone: 'success' | 'error' = 'success') => {
    setToast({ message, tone });
  }, []);

  useEffect(() => {
    if (!toast) return;
    const timer = setTimeout(() => setToast(null), 4000);
    return () => clearTimeout(timer);
  }, [toast]);

  const fetchWorkspace = useCallback(
    async (authToken: string, vaultSecrets?: UnlockedVaultSecrets | null) => {
      setLoadingWorkspace(true);
      try {
        let data = await apiRequest<CryptoWorkspace>('/api/me', { token: authToken });
        // Mantener un colchón de direcciones de un solo uso para recibir pagos sin reutilizar.
        const keys = vaultSecrets ?? secrets;
        if (keys && data.account.freeAddresses < 8) {
          await topUpAddresses(authToken, keys, data.account, 20);
          data = await apiRequest<CryptoWorkspace>('/api/me', { token: authToken });
        }
        setWorkspace(data);
      } catch (err) {
        if (err instanceof Error && /Sesión inválida/.test(err.message)) {
          setToken(null);
          setSecrets(null);
          setWorkspace(null);
        }
        notify(err instanceof Error ? err.message : 'Error al sincronizar bóveda.', 'error');
      } finally {
        setLoadingWorkspace(false);
      }
    },
    [notify, secrets]
  );

  const handleAuthenticated = async (payload: {
    token: string;
    account: Account;
    secrets: UnlockedVaultSecrets;
  }) => {
    setToken(payload.token);
    setSecrets(payload.secrets);
    await fetchWorkspace(payload.token, payload.secrets);
  };

  const handleLogout = () => {
    clearVaultKeyCache();
    clearVaultClientCache();
    setToken(null);
    setSecrets(null);
    setWorkspace(null);
    setSelectedTx(null);
    setActiveTab('overview');
  };

  // Bloqueo automático: cuanto menos tiempo vive la semilla descifrada en memoria, menos
  // ventana tiene una extensión o un script malicioso para leerla.
  const IDLE_LOCK_MS = 10 * 60 * 1000;
  const HIDDEN_LOCK_MS = 5 * 60 * 1000;
  const unlocked = Boolean(token && secrets);
  useEffect(() => {
    if (!unlocked) return;
    let idleTimer: ReturnType<typeof setTimeout>;
    let hiddenTimer: ReturnType<typeof setTimeout> | undefined;
    let hiddenAt: number | null = null;
    const lock = (reason: string) => {
      handleLogout();
      notify(reason);
    };
    const resetIdle = () => {
      clearTimeout(idleTimer);
      idleTimer = setTimeout(() => lock('Bóveda bloqueada por inactividad. Ingresá tu contraseña para seguir.'), IDLE_LOCK_MS);
    };
    const onVisibility = () => {
      const hiddenMsg = 'Bóveda bloqueada: la pestaña estuvo en segundo plano.';
      if (document.hidden) {
        hiddenAt = Date.now();
        // Borra los secretos mientras la pestaña sigue oculta, no recién al volver.
        hiddenTimer = setTimeout(() => lock(hiddenMsg), HIDDEN_LOCK_MS);
      } else {
        clearTimeout(hiddenTimer);
        // Los navegadores demoran los timers de pestañas ocultas: se vuelve a chequear al regresar.
        if (hiddenAt !== null && Date.now() - hiddenAt > HIDDEN_LOCK_MS) return lock(hiddenMsg);
        hiddenAt = null;
        resetIdle();
      }
    };
    const events = ['pointerdown', 'keydown', 'wheel', 'touchstart'] as const;
    events.forEach((e) => window.addEventListener(e, resetIdle, { passive: true }));
    document.addEventListener('visibilitychange', onVisibility);
    resetIdle();
    return () => {
      clearTimeout(idleTimer);
      clearTimeout(hiddenTimer);
      events.forEach((e) => window.removeEventListener(e, resetIdle));
      document.removeEventListener('visibilitychange', onVisibility);
    };
    // handleLogout y notify son estables para este propósito; solo nos importa el estado de bloqueo.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [unlocked]);

  const handleInspectTransaction = (tx: LedgerEntry) => {
    setSelectedTx(tx);
    setActiveTab('inspector');
  };

  if (!token || !secrets) {
    return <AuthVaultGate onAuthenticated={handleAuthenticated} />;
  }

  const activeNav = NAV_ITEMS.find((item) => item.id === activeTab) || NAV_ITEMS[0];

  return (
    <div className="min-h-screen bg-[#080A0F] text-[#F1F5F9] flex">
      {mobileMenuOpen && (
        <div
          className="fixed inset-0 bg-black/70 z-30 lg:hidden"
          onClick={() => setMobileMenuOpen(false)}
        />
      )}

      <aside
        className={`fixed lg:static inset-y-0 left-0 z-40 w-64 bg-[#0D1117] border-r border-white/[0.08] flex flex-col justify-between transition-transform duration-150 ${
          mobileMenuOpen ? 'translate-x-0' : '-translate-x-full lg:translate-x-0'
        }`}
      >
        <div>
          <div className="h-16 px-6 border-b border-white/[0.08] flex items-center justify-between">
            <span className="text-lg font-bold tracking-tight font-['Plus_Jakarta_Sans'] whitespace-nowrap shrink-0">
              Q-Pay AR
            </span>
            <button
              type="button"
              onClick={() => setMobileMenuOpen(false)}
              className="lg:hidden p-1.5 text-[#94A3B8] hover:text-[#F1F5F9]"
              aria-label="Cerrar menú"
            >
              <X className="w-5 h-5" />
            </button>
          </div>

          <nav className="p-4 space-y-1">
            {NAV_ITEMS.map((item) => {
              const Icon = item.icon;
              const isActive = activeTab === item.id;
              return (
                <button
                  key={item.id}
                  type="button"
                  onClick={() => {
                    setActiveTab(item.id);
                    setMobileMenuOpen(false);
                  }}
                  className={`w-full px-3.5 py-2.5 rounded-lg text-sm font-medium flex items-center gap-3 transition-colors whitespace-nowrap ${
                    isActive
                      ? 'bg-[#121822] text-[#F1F5F9] border border-white/[0.08]'
                      : 'text-[#94A3B8] hover:text-[#F1F5F9] hover:bg-[#121822]/50 border border-transparent'
                  }`}
                >
                  <Icon className={`w-4 h-4 shrink-0 ${isActive ? 'text-[#06B6D4]' : ''}`} />
                  <span>{item.label}</span>
                </button>
              );
            })}
          </nav>
        </div>

        <div className="p-4 border-t border-white/[0.08] space-y-3">
          {workspace && (
            <div className="px-2 space-y-1">
              <div className="text-xs font-medium text-[#F1F5F9] truncate">
                {workspace.account.displayName}
              </div>
              <div className="text-xs font-mono text-[#94A3B8] truncate">
                {workspace.account.alias}
              </div>
              <div className="flex items-center gap-1.5 text-xs text-[#10B981]">
                <ShieldCheck className="w-3.5 h-3.5 shrink-0" />
                <span>Bóveda desbloqueada en este navegador</span>
              </div>
            </div>
          )}

          <button
            type="button"
            onClick={handleLogout}
            className="w-full px-3.5 py-2 bg-[#121822] hover:bg-[#1A2230] border border-white/[0.08] rounded-lg text-xs font-medium text-[#CBD5E1] flex items-center justify-center gap-2 transition-colors whitespace-nowrap"
          >
            <LogOut className="w-3.5 h-3.5" />
            <span>Bloquear y salir</span>
          </button>
        </div>
      </aside>

      <div className="flex-1 min-w-0 flex flex-col">
        <header className="h-16 px-6 lg:px-10 border-b border-white/[0.08] bg-[#080A0F] flex items-center justify-between gap-8 shrink-0">
          <div className="flex items-center gap-3 min-w-0">
            <button
              type="button"
              onClick={() => setMobileMenuOpen(true)}
              className="lg:hidden p-2 -ml-2 text-[#94A3B8] hover:text-[#F1F5F9]"
              aria-label="Abrir navegación"
            >
              <Menu className="w-5 h-5" />
            </button>
            <div className="flex items-center gap-2 text-sm truncate">
              <span className="text-[#64748B] whitespace-nowrap">Q-Pay AR</span>
              <span className="text-[#64748B]" aria-hidden="true">/</span>
              <h1 className="font-semibold text-[#F1F5F9] whitespace-nowrap">{activeNav.label}</h1>
            </div>
          </div>

          <div className="flex items-center gap-3 shrink-0">
            <button
              type="button"
              onClick={() => setHideBalances((v) => !v)}
              className="px-3 py-2 bg-[#0D1117] hover:bg-[#121822] border border-white/[0.08] rounded-lg text-xs font-medium text-[#CBD5E1] flex items-center gap-1.5 whitespace-nowrap shrink-0"
            >
              {hideBalances ? <Eye className="w-3.5 h-3.5" /> : <EyeOff className="w-3.5 h-3.5" />}
              <span className="hidden sm:inline">{hideBalances ? 'Mostrar saldos' : 'Ocultar saldos'}</span>
            </button>
            <button
              type="button"
              onClick={() => setActiveTab('transfer')}
              className="px-4 py-2 bg-[#06B6D4] hover:bg-[#0891B2] text-[#080A0F] font-semibold text-xs rounded-lg transition-colors whitespace-nowrap shrink-0"
            >
              Enviar BTC
            </button>
          </div>
        </header>

        <main className="flex-1 px-6 lg:px-10 py-8 max-w-7xl w-full mx-auto">
          {!workspace || (loadingWorkspace && !workspace) ? (
            <div className="space-y-6 animate-pulse">
              <div className="h-44 bg-[#0D1117] border border-white/[0.08] rounded-xl" />
              <div className="h-64 bg-[#0D1117] border border-white/[0.08] rounded-xl" />
            </div>
          ) : (
            <>
              {activeTab === 'overview' && (
                <OverviewView
                  workspace={workspace}
                  secrets={secrets}
                  token={token}
                  hideBalances={hideBalances}
                  onNavigate={setActiveTab}
                  onInspectTransaction={handleInspectTransaction}
                  onRefresh={() => fetchWorkspace(token)}
                  onNotify={notify}
                />
              )}
              {activeTab === 'transfer' && (
                <TransferQrView
                  workspace={workspace}
                  secrets={secrets}
                  token={token}
                  onRefresh={() => fetchWorkspace(token)}
                  onNotify={notify}
                />
              )}
              {activeTab === 'utxo' && (
                <UtxoVaultView
                  workspace={workspace}
                  secrets={secrets}
                  token={token}
                  onRefresh={() => fetchWorkspace(token)}
                  onNotify={notify}
                />
              )}
              {activeTab === 'seismo' && (
                <SeismographView
                  workspace={workspace}
                  secrets={secrets}
                  token={token}
                  onRefresh={() => fetchWorkspace(token)}
                  onNotify={notify}
                />
              )}
              {activeTab === 'swap' && (
                <SwapView
                  workspace={workspace}
                  secrets={secrets}
                  token={token}
                  onRefresh={() => fetchWorkspace(token)}
                  onNotify={notify}
                />
              )}
              {activeTab === 'inspector' && (
                <InspectorView
                  workspace={workspace}
                  secrets={secrets}
                  selectedTx={selectedTx}
                  onSelectTx={setSelectedTx}
                />
              )}
            </>
          )}
        </main>
      </div>

      {toast && (
        <div
          role="status"
          className={`fixed bottom-6 right-6 z-50 max-w-md px-4 py-3 rounded-xl border text-xs font-medium shadow-lg transition-opacity ${
            toast.tone === 'error'
              ? 'bg-[#1A0D10] border-[#EF4444]/40 text-[#FCA5A5]'
              : 'bg-[#0D1117] border-[#06B6D4]/40 text-[#F1F5F9]'
          }`}
        >
          {toast.message}
        </div>
      )}
    </div>
  );
}
