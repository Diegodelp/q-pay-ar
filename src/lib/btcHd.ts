import { HDKey } from '@scure/bip32';
import { generateMnemonic, mnemonicToSeedSync, validateMnemonic } from '@scure/bip39';
import { wordlist } from '@scure/bip39/wordlists/english.js';
import { Address, p2tr } from '@scure/btc-signer/payment.js';
import { pubSchnorr } from '@scure/btc-signer/utils.js';
import { QuantumAddressAudit, UtxoRecord } from '../types/wallet';
import { normalizeMnemonic, toHex, fromHex } from './pqVault';

export const bytesToHex = toHex;
export const hexToBytes = fromHex;

export function createBip39Mnemonic(): string {
  return generateMnemonic(wordlist, 128);
}

export function isValidBip39Mnemonic(mnemonic: string): boolean {
  return validateMnemonic(normalizeMnemonic(mnemonic), wordlist);
}

/** Dirección Taproot de demostración (llave expuesta en reposo) para probar el barrido. */
export function deriveDemoExposedTaprootAddress(mnemonic: string, index = 900): string {
  const master = HDKey.fromMasterSeed(mnemonicToSeedSync(normalizeMnemonic(mnemonic)));
  const child = master.derive(`m/86'/0'/0'/0/${index}`);
  if (!child.privateKey) throw new Error('Error derivando Taproot demo');
  return p2tr(pubSchnorr(child.privateKey)).address;
}

/**
 * Canario personal: rama Taproot separada (cuenta 1') para que nunca coincida con una dirección
 * de uso real. La llave queda expuesta a propósito; solo sirve como cebo.
 */
export function deriveCanaryTaprootAddress(mnemonic: string, index: number): string {
  const master = HDKey.fromMasterSeed(mnemonicToSeedSync(normalizeMnemonic(mnemonic)));
  const child = master.derive(`m/86'/0'/1'/0/${index}`);
  if (!child.privateKey) throw new Error('Error derivando el canario');
  return p2tr(pubSchnorr(child.privateKey)).address;
}

export function isValidBitcoinAddress(address: string): boolean {
  try {
    Address().decode(address.trim());
    return true;
  } catch {
    return false;
  }
}

export function analyzeBitcoinAddress(address: string): QuantumAddressAudit {
  const trimmed = address.trim();
  if (!trimmed) {
    return {
      valid: false,
      scriptKind: 'unknown',
      riskLevel: 'invalid',
      hashBits: 0,
      label: 'Dirección vacía',
      detail: 'Ingresá una dirección Bitcoin para analizar su exposición frente a Shor y Grover.',
    };
  }
  try {
    const decoded = Address().decode(trimmed);
    switch (decoded.type) {
      case 'wsh':
        return {
          valid: true,
          scriptKind: 'p2wsh',
          riskLevel: 'blinded',
          hashBits: 256,
          label: 'P2WSH (script oculto tras SHA-256)',
          detail:
            'Oculta el script hasta el gasto. Si es una bóveda Q-Pay, además exige dos secretos SHA-256: conocer las llaves públicas no alcanza para gastarla.',
        };
      case 'wpkh':
        return {
          valid: true,
          scriptKind: 'p2wpkh',
          riskLevel: 'caution_160',
          hashBits: 160,
          label: 'P2WPKH (llave oculta tras HASH160)',
          detail:
            'Oculta la llave mientras no se gaste ni se reutilice. Si la llave pública se filtra por otro medio (wallet, xpub, servidor), Shor la rompe: no hay candado hash adicional.',
        };
      case 'tr':
        return {
          valid: true,
          scriptKind: 'p2tr',
          riskLevel: 'critical_exposed',
          hashBits: 0,
          label: 'Taproot P2TR (llave expuesta en reposo)',
          detail: 'La dirección contiene la llave pública: vulnerable a Shor sin necesidad de que se gaste.',
        };
      case 'pkh':
        return {
          valid: true,
          scriptKind: 'p2pkh',
          riskLevel: 'caution_160',
          hashBits: 160,
          label: 'Legacy P2PKH (160 bits)',
          detail: 'Si alguna vez se gastó desde esta dirección, su llave pública ya es visible en la cadena.',
        };
      case 'sh':
        return {
          valid: true,
          scriptKind: 'p2sh',
          riskLevel: 'caution_160',
          hashBits: 160,
          label: 'P2SH (160 bits)',
          detail: 'Script envuelto en HASH160; depende de lo que contenga el script.',
        };
      default:
        return {
          valid: true,
          scriptKind: 'unknown',
          riskLevel: 'caution_160',
          hashBits: 0,
          label: 'Formato desconocido',
          detail: 'No se pudo determinar la exposición en reposo.',
        };
    }
  } catch {
    return {
      valid: false,
      scriptKind: 'unknown',
      riskLevel: 'invalid',
      hashBits: 0,
      label: 'Dirección Bitcoin inválida',
      detail: 'El formato no corresponde a una dirección Bitcoin válida.',
    };
  }
}

/**
 * Selección de monedas por grupos de dirección: si dos UTXOs comparten dirección, gastar uno
 * revela el script del otro, así que siempre se gastan juntos. Prefiere el grupo más chico que
 * cubra el monto (evita juntar varias direcciones en una misma transacción).
 */
export function selectUtxoGroups(
  utxos: UtxoRecord[],
  targetSats: number
): { selected: UtxoRecord[]; totalIn: number; groupsUsed: number } {
  const groups = new Map<string, UtxoRecord[]>();
  for (const u of utxos) {
    const g = groups.get(u.address) || [];
    g.push(u);
    groups.set(u.address, g);
  }
  const list = [...groups.values()].map((g) => ({ g, total: g.reduce((s, u) => s + u.amountSats, 0) }));
  if (list.length === 0 || targetSats <= 0) return { selected: [], totalIn: 0, groupsUsed: 0 };
  const single = [...list].sort((a, b) => a.total - b.total).find((x) => x.total >= targetSats);
  if (single) return { selected: single.g, totalIn: single.total, groupsUsed: 1 };
  const picked: typeof list = [];
  let sum = 0;
  for (const x of [...list].sort((a, b) => b.total - a.total)) {
    if (sum >= targetSats) break;
    picked.push(x);
    sum += x.total;
  }
  return { selected: picked.flatMap((x) => x.g), totalIn: sum, groupsUsed: picked.length };
}
