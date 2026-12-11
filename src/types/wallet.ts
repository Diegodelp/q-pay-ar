export type TabId = 'overview' | 'transfer' | 'utxo' | 'swap' | 'inspector' | 'seismo';

export type SecurityMode = 'NORMAL' | 'WARNING' | 'QUANTUM_ALERT';
export type MultisigTier = 5 | 10 | 20;

export interface Account {
  id: string;
  alias: string;
  displayName: string;
  /** Dirección de recepción fija actual (de un solo uso); null si no quedan libres. */
  btcReceiveAddress: string | null;
  nextSlot: number;
  freeAddresses: number;
  btcSats: number;
  lightningSats: number;
  usdcBalance: number;
  securityMode: SecurityMode;
  defaultMultisigN: MultisigTier;
  mlKemPublicKey: string;
  mlDsaPublicKey: string;
  guardianMlKemPublicKey: string;
  encryptedVaultBlob: string;
  createdAt: string;
}

export interface MinerTunnelTarget {
  alias: string;
  displayName: string;
  mlKemPublicKey: string;
  mlDsaPublicKey: string;
}

export interface UtxoRecord {
  id: string;
  txid: string;
  vout: number;
  address: string;
  /** Slot de derivación (bóveda) o índice Taproot (demo). */
  derivationIndex: number;
  amountSats: number;
  status: 'virgin' | 'spent';
  pubkeyExposed: boolean;
  scriptType: 'pq_vault' | 'p2tr_exposed';
  multisigN: number;
  confirmedHeight: number;
  ageBlocks: number;
  spentInTxid: string | null;
  createdAt: string;
}

export interface LedgerEntry {
  id: string;
  txType:
    | 'btc_single_use'
    | 'btc_self_rotation'
    | 'btc_inbound'
    | 'vault_recovery'
    | 'seismic_sweep'
    | 'submarine_swap'
    | 'lightning_pay'
    | 'usdc_send'
    | 'qr_pay'
    | 'swap_btc_usdc'
    | 'swap_usdc_btc'
    | 'inbound_crypto'
    | 'welcome_credit';
  senderId: string;
  recipientId: string;
  senderAlias: string;
  recipientAlias: string;
  asset: 'BTC' | 'LN' | 'USDC';
  amount: number;
  secondaryAsset: string | null;
  secondaryAmount: number | null;
  btcUsdRate: number | null;
  btcTxid: string | null;
  btcRawHex: string | null;
  feeSats: number | null;
  coSignedByGuardian: boolean;
  broadcastMode: 'private_pool' | null;
  minerTunnelCiphertext: string | null;
  minerTunnelIv: string | null;
  minerTunnelEncryptedTx: string | null;
  minerPoolAlias: string | null;
  minerReceiptSignature: string | null;
  minerReceiptPubkey: string | null;
  minerReceiptPayloadJson: string | null;
  mlDsaSignature: string;
  senderMlDsaPublicKey: string;
  signedPayloadJson: string;
  mlKemCiphertext: string | null;
  memoIv: string | null;
  encryptedMemo: string | null;
  createdAt: string;
}

export interface DirectoryContact {
  id: string;
  alias: string;
  displayName: string;
  mlKemPublicKey: string;
  mlDsaPublicKey: string;
  isMerchant: boolean;
}

export interface CryptoMarketRates {
  btcUsd: number;
  satUsd: number;
  feeRateSatVb: number;
  estimatedTxFeeSats: number;
  updatedAt: string;
}

export interface CryptoWorkspace {
  account: Account;
  utxos: UtxoRecord[];
  ledger: LedgerEntry[];
  contacts: DirectoryContact[];
  rates: CryptoMarketRates;
  chain: { height: number; simSecondsPerBlock: number; recoveryCsvBlocks: number };
  seismo: { level: SeismicLevel; label: string; personalTripped: boolean };
  minerTunnel: MinerTunnelTarget | null;
}

export type SeismicLevel = 0 | 1 | 2 | 3;

export interface Canary {
  id: string;
  kind: 'ladder' | 'personal';
  rungBits: number | null;
  derivationIndex: number | null;
  address: string;
  amountSats: number;
  status: 'armed' | 'tripped' | 'retired';
  armedAt: string;
  trippedAt: string | null;
  trippedTxid: string | null;
  impliedLevel: SeismicLevel;
}

export interface SeismographState {
  level: SeismicLevel;
  label: string;
  globalLevel: SeismicLevel;
  personalTripped: boolean;
  ladder: Canary[];
  personal: Canary[];
  policy: { threshold: 1 | 2 | 3; targetMode: 'WARNING' | 'QUANTUM_ALERT'; createdAt: string } | null;
  sweep: {
    id: string;
    txid: string;
    status: 'held' | 'broadcast' | 'stale' | 'replaced';
    inputCount: number;
    createdAt: string;
    broadcastAt: string | null;
  } | null;
  exposedUncovered: number;
  events: Array<{ id: string; canaryId: string; level: SeismicLevel; detail: string; personal: boolean; createdAt: string }>;
}

export interface UnlockedVaultSecrets {
  mnemonic: string;
  mlKemSecretKeyB64: string;
  mlDsaSecretKeyB64: string;
}

export interface QuantumAddressAudit {
  valid: boolean;
  scriptKind: 'p2wsh' | 'p2wpkh' | 'p2tr' | 'p2pkh' | 'p2sh' | 'unknown';
  riskLevel: 'blinded' | 'caution_160' | 'critical_exposed' | 'invalid';
  hashBits: number;
  label: string;
  detail: string;
}
