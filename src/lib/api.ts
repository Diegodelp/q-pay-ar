import {
  ChannelKeys,
  clientHandshakeFinish,
  clientHandshakeStart,
  HandshakeResponse,
  identityFingerprint,
  messageAad,
  openJson,
  sealJson,
  SealedMessage,
} from './pqChannel';

/**
 * Configuración de red.
 * - baseUrl: vacío en la web (mismo origen); en las apps es la URL del servidor del Guardián.
 * - serverKemPublicKeyB64: llave ML-KEM-768 del servidor, FIJADA en el build. Si está presente,
 *   todas las llamadas van por el canal postcuántico y nunca dependen de TLS para autenticar.
 */
interface ApiConfig {
  baseUrl: string;
  serverKemPublicKeyB64: string | null;
}

function envConfig(): ApiConfig {
  const env = (typeof import.meta !== 'undefined' && (import.meta as { env?: Record<string, string> }).env) || {};
  return {
    baseUrl: (env.VITE_QPAY_API_BASE || '').replace(/\/+$/, ''),
    serverKemPublicKeyB64: env.VITE_QPAY_SERVER_KEM_PUBKEY || null,
  };
}

let config: ApiConfig = envConfig();
interface OpenChannel {
  id: string;
  keys: ChannelKeys;
  seq: number;
}
let channel: OpenChannel | null = null;
let handshaking: Promise<OpenChannel> | null = null;

export function configureApi(next: Partial<ApiConfig>) {
  config = { ...config, ...next };
  channel = null;
  handshaking = null;
}

/** Huella de la llave fijada, para mostrarla en la app. */
export function pinnedServerFingerprint(): string | null {
  return config.serverKemPublicKeyB64 ? identityFingerprint(config.serverKemPublicKeyB64) : null;
}

async function ensureChannel(): Promise<OpenChannel> {
  if (channel) return channel;
  if (!handshaking) {
    handshaking = (async () => {
      const { request, state } = clientHandshakeStart(config.serverKemPublicKeyB64!);
      const res = await fetch(`${config.baseUrl}/api/pq/handshake`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(request),
      });
      if (!res.ok) throw new Error(`No se pudo abrir el canal postcuántico (${res.status}).`);
      const response = (await res.json()) as HandshakeResponse;
      const keys = clientHandshakeFinish(request, state, response);
      const opened: OpenChannel = { id: response.channelId, keys, seq: 0 };
      channel = opened;
      return opened;
    })().finally(() => {
      handshaking = null;
    });
  }
  return handshaking;
}

interface RequestOptions {
  method?: string;
  token?: string | null;
  body?: unknown;
}

async function channelRaw(path: string, options: RequestOptions, retried = false): Promise<{ status: number; data: unknown }> {
  const ch = await ensureChannel();
  const seq = ++ch.seq;
  const sealed = await sealJson(ch.keys.c2s, messageAad('c2s', ch.id, seq), {
    method: options.method || 'GET',
    path,
    token: options.token ?? null,
    body: options.body ?? null,
  });
  const res = await fetch(`${config.baseUrl}/api/pq/call`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ channelId: ch.id, seq, ...sealed }),
  });
  const outer = (await res.json().catch(() => ({}))) as Partial<SealedMessage> & { code?: string };
  if (outer.code === 'PQ_CHANNEL_UNKNOWN' && !retried) {
    // El servidor se reinició o el canal venció: apretón de manos nuevo y un solo reintento.
    channel = null;
    return channelRaw(path, options, true);
  }
  if (!outer.iv || !outer.ct) {
    // Cualquier respuesta que no venga sellada por el servidor auténtico se descarta.
    throw new Error('Respuesta no autenticada del servidor.');
  }
  try {
    const inner = await openJson<{ status: number; body: unknown }>(ch.keys.s2c, messageAad('s2c', ch.id, seq), outer as SealedMessage);
    return { status: inner.status, data: inner.body };
  } catch {
    throw new Error('Respuesta alterada o de un servidor no autenticado.');
  }
}

/** Llamada a la API devolviendo estado y datos (sin lanzar por errores HTTP). */
export async function apiRaw(path: string, options: RequestOptions = {}): Promise<{ status: number; data: any }> {
  if (config.serverKemPublicKeyB64) return channelRaw(path, options);

  // Modo sin llave fijada (desarrollo web): HTTP directo.
  const headers: Record<string, string> = { 'Content-Type': 'application/json' };
  if (options.token) headers.Authorization = `Bearer ${options.token}`;
  const response = await fetch(`${config.baseUrl}${path}`, {
    method: options.method || 'GET',
    headers,
    body: options.body !== undefined ? JSON.stringify(options.body) : undefined,
  });
  return { status: response.status, data: await response.json().catch(() => ({})) };
}

export async function apiRequest<T>(path: string, options: RequestOptions = {}): Promise<T> {
  const { status, data } = await apiRaw(path, options);
  if (status >= 400) throw new Error((data as { error?: string } | null)?.error || `Error del servidor (${status})`);
  return data as T;
}
