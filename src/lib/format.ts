import { SecurityMode } from '../types/wallet';

export function formatBtcFromSats(sats: number, hidden = false): string {
  if (hidden) return '•••••••• BTC';
  return `${(sats / 100_000_000).toFixed(6)} BTC`;
}

export function formatSats(sats: number, hidden = false): string {
  if (hidden) return '•••••• sats';
  return `${new Intl.NumberFormat('es-AR', { maximumFractionDigits: 0 }).format(sats)} sats`;
}

export function formatUsdc(amount: number, hidden = false): string {
  if (hidden) return '•••• USDC';
  return `${new Intl.NumberFormat('es-AR', {
    minimumFractionDigits: 2,
    maximumFractionDigits: 2,
  }).format(amount)} USDC`;
}

export function formatUsdRef(amount: number, hidden = false): string {
  if (hidden) return 'USD ••••••';
  return `USD ${new Intl.NumberFormat('es-AR', {
    minimumFractionDigits: 2,
    maximumFractionDigits: 2,
  }).format(amount)}`;
}

export function formatShortDate(iso: string): string {
  const d = new Date(iso);
  return d.toLocaleDateString('es-AR', {
    day: '2-digit',
    month: 'short',
    hour: '2-digit',
    minute: '2-digit',
  });
}

export function shortKeyPreview(key: string, start = 18, end = 12): string {
  if (!key || key.length <= start + end + 3) return key;
  return `${key.slice(0, start)}…${key.slice(-end)}`;
}

export function txTypeLabel(txType: string, isOutgoing: boolean): string {
  switch (txType) {
    case 'btc_single_use':
      return isOutgoing ? 'Envío BTC (bóveda PQ)' : 'Recepción BTC';
    case 'btc_self_rotation':
      return 'Movimiento interno de bóveda';
    case 'btc_inbound':
      return 'Depósito BTC';
    case 'vault_recovery':
      return 'Rescate sin Guardián (CSV)';
    case 'seismic_sweep':
      return 'Barrido automático (sismógrafo)';
    case 'submarine_swap':
      return 'Submarine Swap (demo)';
    case 'lightning_pay':
      return isOutgoing ? 'Pago Lightning (HTLC)' : 'Cobro Lightning';
    case 'usdc_send':
      return isOutgoing ? 'Envío USDC P2P' : 'Cobro USDC';
    case 'qr_pay':
      return isOutgoing ? 'Pago QR instantáneo' : 'Cobro QR';
    case 'swap_btc_usdc':
      return 'Swap LN → USDC';
    case 'swap_usdc_btc':
      return 'Swap USDC → LN';
    case 'inbound_crypto':
      return 'Cobro cifrado P2P';
    case 'welcome_credit':
      return 'Crédito inicial (demo)';
    default:
      return 'Operación cripto';
  }
}

export function securityModeLabel(mode: SecurityMode): string {
  switch (mode) {
    case 'NORMAL':
      return 'Normal';
    case 'WARNING':
      return 'Alerta (solo movimientos propios)';
    case 'QUANTUM_ALERT':
      return 'Crisis (ocultos congelados)';
  }
}
